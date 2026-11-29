package worker

import (
	"bytes"
	"testing"

	"github.com/cf/gnark-plonky2-verifier/types"
)

func TestPublicInputEncoding(t *testing.T) {
	// Also exercise a packed input count divisible by 64, where length alone
	// cannot distinguish words from a legacy proof's bits.
	words := make([]uint64, 64)
	words[0], words[1], words[63] = 0x89abcdef, 0x01234567, 0xffffffff
	packed := types.CommonCircuitData{PublicInputEncoding: packedUint32, NumPublicInputs: uint64(len(words))}
	got, err := publicInputBytes(packed, words)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:8], []byte{1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}) {
		t.Fatalf("unexpected first limb %x", got[:8])
	}
	bits := make([]uint64, 32*len(words))
	for i, word := range words {
		for j := 0; j < 32; j++ {
			bits[32*i+j] = (word >> j) & 1
		}
	}
	legacy, err := publicInputBytes(types.CommonCircuitData{NumPublicInputs: uint64(len(bits))}, bits)
	if err != nil || !bytes.Equal(legacy, got) {
		t.Fatalf("legacy preimage mismatch: %v", err)
	}
	words[1] = 1 << 32
	if _, err := publicInputBytes(packed, words); err == nil {
		t.Fatal("accepted oversized word")
	}
	if _, err := publicInputBytes(packed, words[:4]); err == nil {
		t.Fatal("accepted proof with wrong input count")
	}
	if err := validateInputShape(types.CommonCircuitData{TranscriptVersion: "unknown", NumPublicInputs: 64}, 64); err == nil {
		t.Fatal("accepted unknown transcript")
	}
	if err := validateInputShape(types.CommonCircuitData{PublicInputEncoding: "unknown", NumPublicInputs: 64}, 64); err == nil {
		t.Fatal("accepted unknown encoding")
	}
}
