package worker

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

// The decoder allocates slices from length prefixes. Check compressed point
// widths before locating the second prefix, then bound both counts by size.
func checkPhase2StateBounds(r io.Reader, size int64) error {
	const g1 = curve.SizeOfG1AffineCompressed
	const g2 = curve.SizeOfG2AffineCompressed
	var header [2 + g1]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint16(header[:]) != 0 {
		return fmt.Errorf("unsupported Phase 2 commitment count")
	}
	if header[2]&0x80 == 0 {
		return fmt.Errorf("expected compressed Phase 2 delta")
	}
	remaining := size - int64(len(header))
	var block [1024 * g1]byte
	for i := 0; i < 2; i++ {
		var count uint32
		if err := binary.Read(r, binary.BigEndian, &count); err != nil {
			return err
		}
		n := int64(count) * g1
		remaining -= 4 + n
		if remaining < 0 {
			return fmt.Errorf("declared slice length exceeds Phase 2 state size")
		}
		for n > 0 {
			chunk := block[:min(n, int64(len(block)))]
			if _, err := io.ReadFull(r, chunk); err != nil {
				return err
			}
			for j := 0; j < len(chunk); j += g1 {
				if chunk[j]&0x80 == 0 {
					return fmt.Errorf("expected compressed Phase 2 point")
				}
			}
			n -= int64(len(chunk))
		}
	}
	// G2 delta, update proof (G1 + G2), challenge length and optional digest.
	var tail [2*g2 + g1 + 1]byte
	if _, err := io.ReadFull(r, tail[:]); err != nil {
		return err
	}
	length := tail[len(tail)-1]
	if tail[0]&0x80 == 0 || tail[g2]&0x80 == 0 || tail[g2+g1]&0x80 == 0 ||
		(length != 0 && length != sha256.Size) || remaining != int64(len(tail))+int64(length) {
		return fmt.Errorf("invalid Phase 2 state encoding or length")
	}
	return nil
}

func readPhase2State(src io.ReaderAt, size int64) (*mpcsetup.Phase2, string, error) {
	if err := checkPhase2StateBounds(io.NewSectionReader(src, 0, size), size); err != nil {
		return nil, "", err
	}
	raw, canonical := sha256.New(), sha256.New()
	// The curve decoder reads one compressed point at a time. Hash the
	// incoming blocks once and serve the small reads from memory.
	input := io.TeeReader(io.NewSectionReader(src, 0, size), raw)
	state, err := decodePhase2State(bufio.NewReaderSize(input, 128<<10), size, canonical)
	if err != nil {
		return nil, "", err
	}
	digest := raw.Sum(nil)
	if !bytes.Equal(digest, canonical.Sum(nil)) {
		return nil, "", fmt.Errorf("noncanonical Phase 2 encoding")
	}
	return state, hex.EncodeToString(digest), nil
}

// For an in-memory state, compare the canonical encoding directly with
// the input. This avoids two full SHA-256 passes and a second large buffer.
// The transcript hash is still computed by gnark when it binds the update.
type phase2Encoding []byte

func (remaining *phase2Encoding) Write(p []byte) (int, error) {
	if len(p) > len(*remaining) || !bytes.Equal(p, (*remaining)[:len(p)]) {
		return 0, fmt.Errorf("noncanonical Phase 2 encoding")
	}
	*remaining = (*remaining)[len(p):]
	return len(p), nil
}

func decodePhase2Bytes(raw []byte) (*mpcsetup.Phase2, error) {
	size := int64(len(raw))
	if err := checkPhase2StateBounds(bytes.NewReader(raw), size); err != nil {
		return nil, err
	}
	remaining := phase2Encoding(raw)
	return decodePhase2State(bytes.NewReader(raw), size, &remaining)
}

// Both callers bound the point counts before the decoder allocates slices.
func decodePhase2State(input io.Reader, size int64, canonical io.Writer) (*mpcsetup.Phase2, error) {
	var state mpcsetup.Phase2
	n, err := state.ReadFrom(input)
	if err != nil {
		return nil, err
	}
	written, err := state.WriteTo(canonical)
	if err != nil {
		return nil, err
	}
	if n != size || written != size {
		return nil, fmt.Errorf("noncanonical Phase 2 encoding")
	}
	return &state, nil
}

func readPhase2Challenge(raw []byte) (*mpcsetup.Phase2, error) {
	state, err := decodePhase2Bytes(raw)
	if err != nil {
		return nil, err
	}
	if len(state.Challenge) == 0 {
		return state, checkInitialPublicKey(state)
	}
	if state.Parameters.G1.Delta.IsInfinity() || state.Parameters.G2.Delta.IsInfinity() {
		return nil, fmt.Errorf("contribution delta is the neutral element")
	}
	_, err = ceremonyPublicKeyRecord(&state.Delta)
	return state, err
}

// ValidatePhase2 checks encoding and public key shape, not transcript provenance.
func ValidatePhase2(raw []byte, initial bool) error {
	state, err := readPhase2Challenge(raw)
	if err == nil && initial && len(state.Challenge) != 0 {
		return fmt.Errorf("expected an initial Phase 2 challenge")
	}
	return err
}

// ContributePhase2 accepts an initial challenge or an accepted previous response.
func ContributePhase2(challenge []byte) ([]byte, error) {
	return ContributePhase2Into(challenge, nil)
}

// ContributePhase2Into serializes directly into dst, allocating if nil.
// The decoded state owns its points, so dst may reuse challenge storage.
func ContributePhase2Into(challenge, dst []byte) ([]byte, error) {
	state, err := readPhase2Challenge(challenge)
	if err != nil {
		return nil, err
	}
	size := len(challenge) + sha256.Size - len(state.Challenge)
	if dst != nil && cap(dst) < size {
		return nil, fmt.Errorf("insufficient Phase 2 output buffer")
	}
	state.Contribute()
	if _, err := ceremonyPublicKeyRecord(&state.Delta); err != nil {
		return nil, err
	}
	if dst == nil {
		dst = make([]byte, size)
	}
	out := bytes.NewBuffer(dst[:0:size])
	if _, err := state.WriteTo(out); err != nil {
		return nil, err
	}
	if out.Len() != size {
		return nil, fmt.Errorf("unexpected Phase 2 response length")
	}
	return out.Bytes(), nil
}

func verifyPhase2Transition(previous, current *mpcsetup.Phase2) (record CeremonyPublicKeyRecord, err error) {
	if err = checkContributionShape(previous, current); err != nil {
		return record, err
	}
	if record, err = ceremonyPublicKeyRecord(&current.Delta); err != nil {
		return record, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("invalid Phase 2 points: %v", recovered)
		}
	}()
	return record, previous.Verify(current)
}

// VerifyPhase2 checks one transition from an already trusted head.
func VerifyPhase2(challenge, response []byte) error {
	previous, err := readPhase2Challenge(challenge)
	if err != nil {
		return err
	}
	current, err := decodePhase2Bytes(response)
	if err != nil {
		return err
	}
	_, err = verifyPhase2Transition(previous, current)
	return err
}
