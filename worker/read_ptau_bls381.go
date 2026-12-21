package worker

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"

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
	offsets := map[uint32]int64{}
	for _, s := range sections {
		if size, needed := sizes[s.id]; needed {
			if size != s.size {
				return nil, fmt.Errorf("invalid ptau section %d size", s.id)
			}
			offsets[s.id] = s.offset
		}
	}
	for id := range sizes {
		if _, ok := offsets[id]; !ok {
			return nil, fmt.Errorf("missing ptau section %d", id)
		}
	}
	n := 1 << power
	p := new(mpcsetup.SrsCommons)
	p.G1.Tau = make([]curve.G1Affine, 2*n-1)
	p.G1.AlphaTau = make([]curve.G1Affine, n)
	p.G1.BetaTau = make([]curve.G1Affine, n)
	p.G2.Tau = make([]curve.G2Affine, n)
	for _, section := range []struct {
		id     uint32
		points []curve.G1Affine
	}{{2, p.G1.Tau}, {4, p.G1.AlphaTau}, {5, p.G1.BetaTau}} {
		if err := readBLSSection(f, offsets[section.id], g1, section.points, readBLSG1); err != nil {
			return nil, fmt.Errorf("section %d: %w", section.id, err)
		}
	}
	if err := readBLSSection(f, offsets[3], g2, p.G2.Tau, readBLSG2); err != nil {
		return nil, fmt.Errorf("section 3: %w", err)
	}
	if err := readBLSG2(io.NewSectionReader(f, offsets[6], g2), &p.G2.Beta); err != nil {
		return nil, fmt.Errorf("section 6 point 0: %w", err)
	}
	_, _, gen1, gen2 := curve.Generators()
	if !p.G1.Tau[0].Equal(&gen1) || !p.G2.Tau[0].Equal(&gen2) {
		return nil, fmt.Errorf("invalid BLS12-381 tau generators")
	}
	return p, nil
}

// Read disjoint ranges of the requested prefix without sharing a file cursor.
// Bound concurrency and keep errors in point order even if workers finish out of order.
func readBLSSection[T any](f *os.File, offset, size int64, points []T, decode func(io.Reader, *T) error) error {
	workers := min(runtime.GOMAXPROCS(0), (len(points)+63)/64)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			start, end := len(points)*i/workers, len(points)*(i+1)/workers
			length := int64(end-start) * size
			section := io.NewSectionReader(f, offset+int64(start)*size, length)
			r := bufio.NewReaderSize(section, int(min(length, 65536)))
			for j := start; j < end; j++ {
				if err := decode(r, &points[j]); err != nil {
					errs[i] = fmt.Errorf("point %d: %w", j, err)
					return
				}
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func readBLSG1(r io.Reader, pt *curve.G1Affine) error {
	if err := readBLSCoordinates(r, &pt.X, &pt.Y); err != nil {
		return err
	}
	if pt.IsInfinity() || !pt.IsOnCurve() || !pt.IsInSubGroup() {
		return fmt.Errorf("invalid G1 point")
	}
	return nil
}

func readBLSG2(r io.Reader, pt *curve.G2Affine) error {
	if err := readBLSCoordinates(r, &pt.X.A0, &pt.X.A1, &pt.Y.A0, &pt.Y.A1); err != nil {
		return err
	}
	if pt.IsInfinity() || !pt.IsOnCurve() || !pt.IsInSubGroup() {
		return fmt.Errorf("invalid G2 point")
	}
	return nil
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
