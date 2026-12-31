//go:build js && wasm

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"math/big"
	"syscall/js"

	"github.com/cf/gnark-plonky2-verifier/worker"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	cryptoMPC "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

const maxPoints = 1024
const width = curve.SizeOfG1AffineCompressed

var invalid = errors.New("invalid Phase 2 worker input")
var kem = hpke.DHKEM(ecdh.X25519())

// One short-lived WASM instance per worker. Only the leader samples
// delta and produces the update proof. Helpers receive the inverse via
// one-use HPKE envelopes bound to the hash of the complete challenge.
type participant struct {
	key hpke.PrivateKey
	scalar big.Int
}

func (p *participant) clear() {
	clear(p.scalar.Bits())
	p.scalar = big.Int{}
	p.key = nil
}

func (p *participant) publicKey() ([]byte, error) {
	if p.key != nil || p.scalar.Sign() != 0 {
		return nil, invalid
	}
	key, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}
	p.key = key
	return key.PublicKey().Bytes(), nil
}

func context(digest []byte) []byte {
	return append([]byte("psy/phase2/worker/v1/"), digest...)
}

// The compact state has empty PKK and Z vectors. Those vectors are
// validated and updated in bounded blocks. The proof binds the full
// canonical input, including the two original vector lengths.
func (p *participant) start(compact, digest []byte, keys [][]byte) ([]byte, [][]byte, error) {
	if p.key != nil || p.scalar.Sign() != 0 || len(keys) > 7 || len(digest) != sha256.Size || len(compact) > 512 {
		return nil, nil, invalid
	}
	if err := worker.ValidatePhase2(compact, false); err != nil {
		return nil, nil, err
	}
	var state mpcsetup.Phase2
	if _, err := state.ReadFrom(bytes.NewReader(compact)); err != nil {
		return nil, nil, err
	}
	g1 := &state.Parameters.G1
	if len(g1.Z) != 0 || len(g1.PKK) != 0 || len(state.Sigmas) != 0 {
		return nil, nil, invalid
	}
	var delta fr.Element
	defer delta.SetZero()
	state.Challenge = digest
	state.Delta = cryptoMPC.UpdateValues(&delta, digest, mpcsetup.DST_DELTA, &g1.Delta, &state.Parameters.G2.Delta)
	if delta.IsZero() {
		return nil, nil, invalid
	}
	var out bytes.Buffer
	if _, err := state.WriteTo(&out); err != nil {
		return nil, nil, err
	}
	if err := worker.ValidatePhase2(out.Bytes(), false); err != nil {
		return nil, nil, err
	}
	delta.Inverse(&delta)
	secret := delta.Bytes()
	defer clear(secret[:])
	envelopes := make([][]byte, len(keys))
	for i, raw := range keys {
		pub, err := kem.NewPublicKey(raw)
		if err != nil {
			return nil, nil, err
		}
		envelopes[i], err = hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), context(digest), secret[:])
		if err != nil {
			return nil, nil, err
		}
	}
	delta.BigInt(&p.scalar)
	return out.Bytes(), envelopes, nil
}

func (p *participant) accept(envelope, digest []byte) error {
	if p.key == nil || p.scalar.Sign() != 0 || len(digest) != sha256.Size {
		return invalid
	}
	key := p.key
	p.key = nil
	secret, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), context(digest), envelope)
	if err != nil {
		return err
	}
	defer clear(secret)
	var inverse fr.Element
	defer inverse.SetZero()
	if err := inverse.SetBytesCanonical(secret); err != nil || inverse.IsZero() {
		return invalid
	}
	inverse.BigInt(&p.scalar)
	return nil
}

// The browser accepts only the commitment-free compressed format. SetBytes
// performs the on-curve and subgroup checks. Round-trip every input before
// overwriting its block, including encodings of infinity.
func (p *participant) scale(block []byte) error {
	if p.scalar.Sign() == 0 || len(block) == 0 || len(block) > maxPoints*width || len(block)%width != 0 {
		return invalid
	}
	for len(block) > 0 {
		raw := block[:width]
		var point curve.G1Affine
		if n, err := point.SetBytes(raw); err != nil || n != width {
			return invalid
		}
		canonical := point.Bytes()
		if !bytes.Equal(raw, canonical[:]) {
			return invalid
		}
		point.ScalarMultiplication(&point, &p.scalar)
		encoded := point.Bytes()
		copy(raw, encoded[:])
		block = block[width:]
	}
	return nil
}

func input(v js.Value, limit int) []byte {
	if !v.InstanceOf(js.Global().Get("Uint8Array")) || v.Length() > limit {
		panic(invalid)
	}
	b := make([]byte, v.Length())
	if js.CopyBytesToGo(b, v) != len(b) {
		panic(invalid)
	}
	return b
}

func output(b []byte) js.Value {
	v := js.Global().Get("Uint8Array").New(len(b))
	if js.CopyBytesToJS(v, b) != len(b) {
		panic(invalid)
	}
	return v
}

func (p *participant) call(_ js.Value, args []js.Value) (result any) {
	defer func() {
		if recover() != nil || result == nil {
			p.clear()
			result = js.Null()
		}
	}()
	switch args[0].String() {
	case "key":
		if key, err := p.publicKey(); err == nil {
			return output(key)
		}
	case "start":
		if args[3].Length() > 7 {
			return nil
		}
		keys := make([][]byte, args[3].Length())
		for i := range keys {
			keys[i] = input(args[3].Index(i), 32)
		}
		header, envelopes, err := p.start(input(args[1], 512), input(args[2], sha256.Size), keys)
		if err == nil {
			reply := []any{output(header)}
			for _, b := range envelopes {
				reply = append(reply, output(b))
			}
			return reply
		}
	case "accept":
		if p.accept(input(args[1], 128), input(args[2], sha256.Size)) == nil {
			return true
		}
	case "scale":
		b := input(args[1], maxPoints*width)
		if p.scale(b) == nil {
			return output(b)
		}
	case "close":
		p.clear()
		return true
	}
	return nil
}

func init() {
	var p participant
	js.Global().Set("phase2Batch", js.FuncOf(p.call))
}
