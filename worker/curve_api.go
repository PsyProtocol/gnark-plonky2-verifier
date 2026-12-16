package worker

import (
	"fmt"

	"github.com/consensys/gnark-crypto/ecc"
)

// Unsuffixed APIs use BLS12-381. The transcript validates the selected curve
// and never switches the circuit, proving key or Phase 1 reader.

func SetupJSON(common, proof, verifier, keystore string) error {
	return SetupJSONBLS381(common, proof, verifier, keystore)
}

func SetupJSONBLS381(common, proof, verifier, keystore string) error {
	return setupJSON(ecc.BLS12_381, common, proof, verifier, keystore, "")
}

func SetupJSONBN254(common, proof, verifier, keystore string) error {
	return setupJSON(ecc.BN254, common, proof, verifier, keystore, "")
}

func SetupFromPhase1JSON(common, proof, verifier, keystore, phase1 string) error {
	return SetupFromPhase1JSONBLS381(common, proof, verifier, keystore, phase1)
}

func SetupFromPhase1JSONBLS381(common, proof, verifier, keystore, phase1 string) error {
	if phase1 == "" {
		return fmt.Errorf("Phase1 path is required")
	}
	return setupJSON(ecc.BLS12_381, common, proof, verifier, keystore, phase1)
}

func SetupFromPhase1JSONBN254(common, proof, verifier, keystore, phase1 string) error {
	if phase1 == "" {
		return fmt.Errorf("Phase1 path is required")
	}
	return setupJSON(ecc.BN254, common, proof, verifier, keystore, phase1)
}

func GenerateProof(common, proof, verifier, keystore string) (string, string) {
	return GenerateProofBLS381(common, proof, verifier, keystore)
}

func GenerateProofBLS381(common, proof, verifier, keystore string) (string, string) {
	return generateProof(ecc.BLS12_381, common, proof, verifier, keystore, "")
}

func GenerateProofBN254(common, proof, verifier, keystore string) (string, string) {
	return generateProof(ecc.BN254, common, proof, verifier, keystore, "")
}

func GenerateProofFromPhase1(common, proof, verifier, keystore, phase1 string) (string, string) {
	return GenerateProofFromPhase1BLS381(common, proof, verifier, keystore, phase1)
}

func GenerateProofFromPhase1BLS381(common, proof, verifier, keystore, phase1 string) (string, string) {
	if phase1 == "" {
		return "error: Phase1 path is required", ""
	}
	return generateProof(ecc.BLS12_381, common, proof, verifier, keystore, phase1)
}

func GenerateProofFromPhase1BN254(common, proof, verifier, keystore, phase1 string) (string, string) {
	if phase1 == "" {
		return "error: Phase1 path is required", ""
	}
	return generateProof(ecc.BN254, common, proof, verifier, keystore, phase1)
}

func CompileCircuitJSON(common, proof, verifier, output string) error {
	return CompileCircuitJSONBLS381(common, proof, verifier, output)
}

func CompileCircuitJSONBLS381(common, proof, verifier, output string) error {
	return compileCircuitJSON(ecc.BLS12_381, common, proof, verifier, output)
}

func CompileCircuitJSONBN254(common, proof, verifier, output string) error {
	return compileCircuitJSON(ecc.BN254, common, proof, verifier, output)
}
