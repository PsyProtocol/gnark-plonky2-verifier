package challenger

import (
	"math/big"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/poseidon"
	"github.com/consensys/gnark/frontend"
)

type nativeTranscript struct {
	words   []bufferedInput
	state   poseidon.NativeState
	tokens  []frontend.Variable
	outputs []frontend.Variable
}

// The digest prefix lies above every tagged packet of up to three u64 words.
func (c *Chip) absorbDigest(hash poseidon.NativeHashOut) {
	c.token(new(big.Int).Lsh(big.NewInt(1), 200))
	c.token(hash)
}

func (c *Chip) nativeChallenge() gl.Variable {
	if len(c.native.outputs) == 0 {
		c.flushWords()
		c.permute(2 + len(c.native.tokens))
		c.native.outputs = append(c.native.outputs, c.native.state[1:]...)
	}
	j := len(c.native.outputs) - 1
	x := c.native.outputs[j]
	c.native.outputs = c.native.outputs[:j]
	// Enforce canonical native field bits. Folding limbs first bounds the integer sum
	// below 2^130, so quotient * p + remainder cannot wrap in the host field.
	bits := c.api.ToBinary(x, c.api.Compiler().FieldBitLen())
	var sum frontend.Variable = 0
	for i := 0; i < len(bits); i += 64 {
		end := i + 64
		if end > len(bits) {
			end = len(bits)
		}
		limb := c.api.FromBinary(bits[i:end]...)
		coeff := new(big.Int).Lsh(big.NewInt(1), uint(i))
		coeff.Mod(coeff, gl.MODULUS)
		sum = c.api.Add(sum, c.api.Mul(limb, coeff))
	}
	return gl.New(c.api).ReduceWithBound(gl.NewVariable(sum), 67)
}

func (c *Chip) flushWords() {
	if len(c.native.words) == 0 {
		return
	}
	var value frontend.Variable = new(big.Int).Lsh(big.NewInt(1), uint(64*len(c.native.words)))
	chip := gl.New(c.api)
	for i, input := range c.native.words {
		x := input.value
		switch input.mode {
		case reduceInput:
			x = chip.Reduce(x)
		case checkCanonicalInput:
			chip.RangeCheck(x)
		case canonicalByConstruction:
		default:
			panic("absorption mode")
		}
		value = c.api.Add(value, c.api.Mul(x.Limb, new(big.Int).Lsh(big.NewInt(1), uint(64*i))))
	}
	c.native.words = c.native.words[:0]
	c.token(value)
}

func (c *Chip) token(value frontend.Variable) {
	c.native.tokens = append(c.native.tokens, value)
	if len(c.native.tokens) == 3 {
		c.permute(1)
	}
}

func (c *Chip) permute(tag int) {
	c.native.state[0] = c.api.Add(c.native.state[0], 0x46530000+tag)
	for i, v := range c.native.tokens {
		c.native.state[i+1] = c.api.Add(c.native.state[i+1], v)
	}
	c.native.state = c.outerHash.Poseidon(c.native.state)
	c.native.tokens = c.native.tokens[:0]
}
