package worker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/bits"
	"path/filepath"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
)

// ExportBLS381SolidityVerifier needs only the verifying key from a node keystore.
func ExportBLS381SolidityVerifier(dir string) (string, error) {
	vk, err := ReadVerifyingKey(ecc.BLS12_381, filepath.Join(dir, VK_PATH))
	if err != nil {
		return "", fmt.Errorf("read BLS12-381 verifying key: %w", err)
	}
	var out bytes.Buffer
	if err := vk.ExportSolidity(&out); err != nil {
		return "", fmt.Errorf("export BLS12-381 verifier: %w", err)
	}
	return out.String(), nil
}

// InitializeBLS381 preloads an existing three-file node keystore.
func InitializeBLS381(dir string) error {
	_, err := loadBLS(dir)
	return err
}

type blsStore struct {
	cc *cs.R1CS
	pk *g16.ProvingKey
	vk *g16.VerifyingKey
}

var blsStores sync.Map

func loadBLS(dir string) (*blsStore, error) {
	dir = filepath.Clean(dir)
	if v, ok := blsStores.Load(dir); ok {
		return v.(*blsStore), nil
	}
	cc, err := ReadCircuit(ecc.BLS12_381, filepath.Join(dir, CIRCUIT_PATH))
	if err != nil {
		return nil, err
	}
	if cc.Field().Cmp(ecc.BLS12_381.ScalarField()) != 0 {
		return nil, fmt.Errorf("expected a BLS12-381 keystore, regenerate the Groth16 keys")
	}
	vk, err := ReadVerifyingKey(ecc.BLS12_381, filepath.Join(dir, VK_PATH))
	if err != nil {
		return nil, err
	}
	pk, err := ReadProvingKey(ecc.BLS12_381, filepath.Join(dir, PK_PATH))
	if err != nil {
		return nil, err
	}
	s := &blsStore{cc.(*cs.R1CS), pk.(*g16.ProvingKey), vk.(*g16.VerifyingKey)}
	blsStores.Store(dir, s)
	return s, nil
}

func setupBLS(cc *cs.R1CS, dir, phase1 string) error {
	if len(cc.GetCommitments().CommitmentIndexes()) != 0 {
		return fmt.Errorf("BLS bridge proofs require zero commitments")
	}
	var pk g16.ProvingKey
	var vk g16.VerifyingKey
	if phase1 == "" {
		if err := g16.Setup(cc, &pk, &vk); err != nil {
			return err
		}
	} else {
		n := cc.GetNbConstraints()
		p, err := ReadBLS381Phase1(phase1, uint(bits.Len(uint(n-1))))
		if err != nil {
			return err
		}
		// Local Phase 2, not a multi-party ceremony.
		var response mpcsetup.Phase2
		evals := response.Initialize(cc, p)
		response.Contribute()
		proving, verifying := response.Seal(p, &evals, nil)
		pk, vk = *proving.(*g16.ProvingKey), *verifying.(*g16.VerifyingKey)
	}
	blsStores.Delete(filepath.Clean(dir))
	if err := WriteCircuit(cc, filepath.Join(dir, CIRCUIT_PATH)); err != nil {
		return err
	}
	if err := WriteVerifyingKey(&vk, filepath.Join(dir, VK_PATH)); err != nil {
		return err
	}
	if err := WriteProvingKey(&pk, filepath.Join(dir, PK_PATH)); err != nil {
		return err
	}
	return nil
}

func blsProofJSON(p *g16.Proof, d [32]byte) ([]byte, error) {
	if len(p.Commitments) != 0 {
		return nil, fmt.Errorf("unsupported BLS commitments")
	}
	// Preserve the node's uncompressed A, B (c0,c1), C layout with 48-byte coordinates.
	return json.Marshal(map[string]any{
		"pi_a":          [2]string{fmt.Sprintf("%x", p.Ar.X.Bytes()), fmt.Sprintf("%x", p.Ar.Y.Bytes())},
		"pi_b":          [2][2]string{{fmt.Sprintf("%x", p.Bs.X.A0.Bytes()), fmt.Sprintf("%x", p.Bs.X.A1.Bytes())}, {fmt.Sprintf("%x", p.Bs.Y.A0.Bytes()), fmt.Sprintf("%x", p.Bs.Y.A1.Bytes())}},
		"pi_c":          [2]string{fmt.Sprintf("%x", p.Krs.X.Bytes()), fmt.Sprintf("%x", p.Krs.Y.Bytes())},
		"public_inputs": [2]string{fmt.Sprintf("%064x", d[:16]), fmt.Sprintf("%064x", d[16:])},
	})
}
