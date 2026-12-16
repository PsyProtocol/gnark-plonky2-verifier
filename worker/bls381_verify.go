package worker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/pedersen"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
)

// VerifyProofBLS381 accepts the proof and trusted VK formats emitted by GenerateProof.
func VerifyProofBLS381(proofString, vkString string) string {
	var raw proofJSON
	if json.Unmarshal([]byte(proofString), &raw) != nil || !raw.validShape(fp.Bytes) {
		return "false"
	}
	if raw.verifyBLS381([]byte(vkString)) {
		return "true"
	}
	return "false"
}

func (p *proofJSON) verifyBLS381(key []byte) bool {
	if p.Commitments != "" || p.CommitmentPok != "" {
		return false
	}
	var proof g16.Proof
	// pi_b is (c0,c1) in JSON. Decode canonical coordinates without accepting
	// point compression flags or reducing values modulo the base field.
	coordinates := []string{p.PiA[0], p.PiA[1], p.PiB[0][0], p.PiB[0][1], p.PiB[1][0], p.PiB[1][1], p.PiC[0], p.PiC[1]}
	for i, x := range []*fp.Element{&proof.Ar.X, &proof.Ar.Y, &proof.Bs.X.A0, &proof.Bs.X.A1, &proof.Bs.Y.A0, &proof.Bs.Y.A1, &proof.Krs.X, &proof.Krs.Y} {
		if !decodeBLSCoordinate(x, coordinates[i]) {
			return false
		}
	}
	var digest [32]byte
	for i, v := range p.PublicInputs {
		b, err := hex.DecodeString(v)
		if err != nil || !bytes.Equal(b[:16], make([]byte, 16)) {
			return false
		}
		copy(digest[i*16:], b[16:])
	}
	vk, ok := decodeBLS381VK(key)
	return ok && VerifyBLS381(&proof, vk, digest) == nil
}

// Accept current gnark JSON or the legacy hex-coordinate VK, never both.
func decodeBLS381VK(key []byte) (*g16.VerifyingKey, bool) {
	var wire struct {
		g16.VerifyingKey
		CommitmentKey string
		Alpha         []string   `json:"alpha_g1"`
		K             [][]string `json:"gamma_abc_g1"`
		Beta          [][]string `json:"beta_g2"`
		Gamma         [][]string `json:"gamma_g2"`
		Delta         [][]string `json:"delta_g2"`
	}
	vk := &wire.VerifyingKey
	if json.Unmarshal(key, &wire) != nil || len(vk.CommitmentKeys) != 0 || len(vk.PublicAndCommitmentCommitted) != 0 {
		return nil, false
	}
	var unused pedersen.VerifyingKey
	if validateUnusedCommitmentKey(wire.CommitmentKey, bls.SizeOfG2AffineUncompressed, &unused) != nil {
		return nil, false
	}
	if wire.Alpha != nil || wire.K != nil || wire.Beta != nil || wire.Gamma != nil || wire.Delta != nil {
		if vk.G1.K != nil || !vk.G1.Alpha.IsInfinity() || !vk.G2.Beta.IsInfinity() || !vk.G2.Gamma.IsInfinity() || !vk.G2.Delta.IsInfinity() {
			return nil, false
		}
		if len(wire.K) != 3 || !decodeBLSG1(&vk.G1.Alpha, wire.Alpha) ||
			!decodeBLSG2(&vk.G2.Beta, wire.Beta) || !decodeBLSG2(&vk.G2.Gamma, wire.Gamma) || !decodeBLSG2(&vk.G2.Delta, wire.Delta) {
			return nil, false
		}
		vk.G1.K = make([]bls.G1Affine, len(wire.K))
		for i := range wire.K {
			if !decodeBLSG1(&vk.G1.K[i], wire.K[i]) {
				return nil, false
			}
		}
	}
	if len(vk.G1.K) != 3 {
		return nil, false
	}
	if vk.G1.Alpha.IsInfinity() || !vk.G1.Alpha.IsInSubGroup() {
		return nil, false
	}
	for _, k := range vk.G1.K {
		if !k.IsInSubGroup() {
			return nil, false
		}
	}
	for _, q := range []*bls.G2Affine{&vk.G2.Beta, &vk.G2.Gamma, &vk.G2.Delta} {
		if q.IsInfinity() || !q.IsInSubGroup() {
			return nil, false
		}
	}
	return vk, vk.Precompute() == nil
}

func decodeBLSCoordinate(x *fp.Element, encoded string) bool {
	if len(encoded) != 2*fp.Bytes {
		return false
	}
	var buf [fp.Bytes]byte
	_, err := hex.Decode(buf[:], []byte(encoded))
	return err == nil && x.SetBytesCanonical(buf[:]) == nil
}

func decodeBLSG1(q *bls.G1Affine, xy []string) bool {
	return len(xy) == 2 && decodeBLSCoordinate(&q.X, xy[0]) && decodeBLSCoordinate(&q.Y, xy[1])
}

func decodeBLSG2(q *bls.G2Affine, xy [][]string) bool {
	return len(xy) == 2 && len(xy[0]) == 2 && len(xy[1]) == 2 &&
		decodeBLSCoordinate(&q.X.A0, xy[0][0]) && decodeBLSCoordinate(&q.X.A1, xy[0][1]) &&
		decodeBLSCoordinate(&q.Y.A0, xy[1][0]) && decodeBLSCoordinate(&q.Y.A1, xy[1][1])
}
