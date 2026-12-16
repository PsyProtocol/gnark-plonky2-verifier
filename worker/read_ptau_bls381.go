package worker

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

// ReadBLS381Phase1 imports the monomial prefix required by gnark's InitPhase2.
// Point validation does not authenticate the powers or the contribution chain.
func ReadBLS381Phase1(path string, power uint) (*mpcsetup.SrsCommons, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	width, filePower, ceremonyPower, ok, sections, err := readPtauSections(f, fp.Modulus())
	if err != nil {
		return nil, err
	}
	if !ok || width != fp.Bytes {
		return nil, fmt.Errorf("expected BLS12-381 ptau")
	}
	if power == 0 || power > uint(filePower) || filePower > ceremonyPower || ceremonyPower > 32 {
		return nil, fmt.Errorf("invalid ptau power: requested %d, file %d, ceremony %d", power, filePower, ceremonyPower)
	}
	full := uint64(1) << filePower
	const g1 = 2 * fp.Bytes
	const g2 = 2 * g1
	sizes := map[uint32]uint64{2: (2*full - 1) * g1, 3: full * g2, 4: full * g1, 5: full * g1, 6: g2}
	readers := map[uint32]*bufio.Reader{}
	for _, s := range sections {
		if size, needed := sizes[s.id]; needed {
			if size != s.size {
				return nil, fmt.Errorf("invalid ptau section %d size", s.id)
			}
			readers[s.id] = bufio.NewReaderSize(io.NewSectionReader(f, s.offset, int64(s.size)), 65536)
		}
	}
	for id := range sizes {
		if readers[id] == nil {
			return nil, fmt.Errorf("missing ptau section %d", id)
		}
	}
	n := 1 << power
	result := new(mpcsetup.SrsCommons)
	p := result
	p.G1.Tau = make([]curve.G1Affine, 2*n-1)
	p.G1.AlphaTau = make([]curve.G1Affine, n)
	p.G1.BetaTau = make([]curve.G1Affine, n)
	p.G2.Tau = make([]curve.G2Affine, n)
	for id, points := range map[uint32][]curve.G1Affine{2: p.G1.Tau, 4: p.G1.AlphaTau, 5: p.G1.BetaTau} {
		for i := range points {
			pt := &points[i]
			if err := readBLSCoordinates(readers[id], &pt.X, &pt.Y); err != nil {
				return nil, fmt.Errorf("section %d point %d: %w", id, i, err)
			}
			if pt.IsInfinity() || !pt.IsOnCurve() || !pt.IsInSubGroup() {
				return nil, fmt.Errorf("invalid G1 point in section %d at %d", id, i)
			}
		}
	}
	for i := 0; i <= n; i++ {
		id, pt := uint32(6), &p.G2.Beta
		if i < n {
			id, pt = 3, &p.G2.Tau[i]
		}
		if err := readBLSCoordinates(readers[id], &pt.X.A0, &pt.X.A1, &pt.Y.A0, &pt.Y.A1); err != nil {
			return nil, fmt.Errorf("section %d point %d: %w", id, i, err)
		}
		if pt.IsInfinity() || !pt.IsOnCurve() || !pt.IsInSubGroup() {
			return nil, fmt.Errorf("invalid G2 point in section %d at %d", id, i)
		}
	}
	_, _, gen1, gen2 := curve.Generators()
	if !p.G1.Tau[0].Equal(&gen1) || !p.G2.Tau[0].Equal(&gen2) {
		return nil, fmt.Errorf("invalid BLS12-381 tau generators")
	}
	return result, nil
}

func readBLSCoordinates(r io.Reader, coords ...*fp.Element) error {
	var raw [fp.Bytes]byte
	for _, x := range coords {
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return err
		}
		// Check the residue as an integer, but do not convert to Montgomery twice.
		// snarkjs and gnark-crypto both use R = 2^384 for BLS12-381 Fp.
		if _, err := fp.LittleEndian.Element(&raw); err != nil {
			return err
		}
		for i := range x {
			x[i] = binary.LittleEndian.Uint64(raw[i*8:])
		}
	}
	return nil
}
