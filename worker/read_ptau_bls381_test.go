package worker

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark/backend/groth16"
	g16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type ptauBLSCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *ptauBLSCircuit) Define(api frontend.API) error {
	x := c.X
	for i := 0; i < 150; i++ {
		x = api.Mul(x, x)
	}
	api.AssertIsEqual(x, c.Y)
	return nil
}

func TestCardanoBLS381Ptau(t *testing.T) {
	path := os.Getenv("PSY_CARDANO_PTAU_08")
	if path == "" {
		path = "../pot23_final_08.ptau"
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) && os.Getenv("PSY_CARDANO_PTAU_08") == "" {
		t.Skip("place Cardano pot23_final_08.ptau at repository root")
	}
	if err != nil {
		t.Fatal(err)
	}
	checkBLS381Ptau(t, path, raw)
}

// Fixed test-only trapdoors make a reproducible monomial SRS. Never use these
// parameters for real proofs. Write raw Montgomery limbs in snarkjs order.
func syntheticBLS381Ptau(t testing.TB) (string, []byte) {
	t.Helper()
	const power = 8
	const n = 1 << power
	_, _, g1, g2 := curve.Generators()
	var buf bytes.Buffer
	write := func(x any) {
		if err := binary.Write(&buf, binary.LittleEndian, x); err != nil {
			t.Fatal(err)
		}
	}
	section := func(id uint32, size uint64) { write(id); write(size) }
	buf.WriteString("ptau")
	write(uint32(1))
	write(uint32(6))
	section(1, 60)
	write(uint32(48))
	modulus := fp.Modulus().Bytes()
	slices.Reverse(modulus)
	buf.Write(modulus)
	write(uint32(power))
	write(uint32(23))
	tau := big.NewInt(5)
	next := func(k *big.Int) { k.Mul(k, tau).Mod(k, ecc.BLS12_381.ScalarField()) }
	writeG1 := func(id uint32, count int, start int64) {
		section(id, uint64(count)*96)
		k := big.NewInt(start)
		for i := 0; i < count; i++ {
			var point curve.G1Affine
			point.ScalarMultiplication(&g1, k)
			write(point.X)
			write(point.Y)
			next(k)
		}
	}
	writeG2 := func(id uint32, count int, start int64) {
		section(id, uint64(count)*192)
		k := big.NewInt(start)
		for i := 0; i < count; i++ {
			var point curve.G2Affine
			point.ScalarMultiplication(&g2, k)
			write(point.X.A0)
			write(point.X.A1)
			write(point.Y.A0)
			write(point.Y.A1)
			next(k)
		}
	}
	writeG1(2, 2*n-1, 1)
	writeG2(3, n, 1)
	writeG1(4, n, 7)
	writeG1(5, n, 11)
	writeG2(6, 1, 11)
	path := filepath.Join(t.TempDir(), "synthetic.ptau")
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path, buf.Bytes()
}

func BenchmarkBLS381Phase1(b *testing.B) {
	path, _ := syntheticBLS381Ptau(b)
	for b.Loop() {
		if _, err := ReadBLS381Phase1(path, 8); err != nil {
			b.Fatal(err)
		}
	}
}

func TestBLS381PtauParallel(t *testing.T) {
	path, raw := syntheticBLS381Ptau(t)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	serial, err := ReadBLS381Phase1(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	runtime.GOMAXPROCS(3) // Neither 511 nor 256 divides evenly.
	parallel, err := ReadBLS381Phase1(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(serial, parallel) {
		t.Fatal("parallel import changed SRS")
	}
	// Corrupt the last point of the G2 tau section.
	end := 96 + 511*96 + 12 + 256*192
	clear(raw[end-192 : end])
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBLS381Phase1(path, 8); err == nil {
		t.Fatal("accepted invalid final G2 tau point")
	}
}

func TestBLS381Ptau(t *testing.T) {
	path, raw := syntheticBLS381Ptau(t)
	prefix, err := ReadBLS381Phase1(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(prefix.G1.Tau) != 15 || len(prefix.G2.Tau) != 8 {
		t.Fatal("wrong prefix lengths")
	}
	checkBLS381Ptau(t, path, raw)
}

func checkBLS381Ptau(t *testing.T, path string, raw []byte) {
	t.Helper()
	p, err := ReadBLS381Phase1(path, 8)
	if err != nil {
		t.Fatal(err)
	}
	a := p
	t.Logf("G1 tau=%d alpha=%d beta=%d G2 tau=%d + beta", len(a.G1.Tau), len(a.G1.AlphaTau), len(a.G1.BetaTau), len(a.G2.Tau))
	if _, err = ReadBLS381Phase1(path, 9); err == nil {
		t.Fatal("accepted insufficient capacity")
	}
	if _, err = ReadPhase1(path, 8); err == nil {
		t.Fatal("BN254 parser accepted BLS file")
	}
	bad := filepath.Join(t.TempDir(), "bad.ptau")
	if err = os.WriteFile(bad, raw[:len(raw)-1], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadBLS381Phase1(bad, 8); err == nil {
		t.Fatal("accepted truncated file")
	}
	// The first G1 point follows the file header, section 1 and section 2 header.
	clear(raw[96:192])
	if err = os.WriteFile(bad, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = ReadBLS381Phase1(bad, 8); err == nil {
		t.Fatal("accepted point at infinity")
	}
	field := ecc.BLS12_381.ScalarField()
	r, err := frontend.Compile(field, r1cs.NewBuilder, &ptauBLSCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	cc := r.(*cs.R1CS)
	t.Logf("constraints=%d", cc.GetNbConstraints())
	var initial mpcsetup.Phase2
	evals := initial.Initialize(cc, p)
	var buf bytes.Buffer
	if _, err = initial.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	var response mpcsetup.Phase2
	if _, err = response.ReadFrom(&buf); err != nil {
		t.Fatal(err)
	}
	response.Contribute()
	if err = initial.Verify(&response); err != nil {
		t.Fatal(err)
	}
	var stored bytes.Buffer
	if _, err = evals.WriteTo(&stored); err != nil {
		t.Fatal(err)
	}
	var decoded mpcsetup.Phase2Evaluations
	if _, err = decoded.ReadFrom(&stored); err != nil {
		t.Fatal(err)
	}
	if len(decoded.G1.VKK) != cc.GetNbPublicVariables() {
		t.Fatal("lost public input points during evaluation serialization")
	}
	pk, vk := response.Seal(p, &decoded, nil)
	y := new(big.Int).Exp(big.NewInt(3), new(big.Int).Lsh(big.NewInt(1), 150), field)
	w, err := frontend.NewWitness(&ptauBLSCircuit{X: 3, Y: y}, field)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := setupBLS(cc, dir, path); err != nil {
		t.Fatal(err)
	}
	store, err := loadBLS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer blsStores.Delete(dir)
	local, err := g16.Prove(store.cc, store.pk, w)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := groth16.Prove(cc, pk, w)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := w.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err = groth16.Verify(local, store.vk, pub); err != nil {
		t.Fatal(err)
	}
	if err = groth16.Verify(proof, vk, pub); err != nil {
		t.Fatal(err)
	}
	wrong, err := frontend.NewWitness(&ptauBLSCircuit{Y: 0}, field, frontend.PublicOnly())
	if err != nil {
		t.Fatal(err)
	}
	if groth16.Verify(proof, vk, wrong) == nil {
		t.Fatal("accepted wrong output")
	}
}

func BenchmarkBLS381PtauSetup(b *testing.B) {
	path, _ := syntheticBLS381Ptau(b)
	r, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &ptauBLSCircuit{})
	if err != nil {
		b.Fatal(err)
	}
	cc := r.(*cs.R1CS)
	for b.Loop() {
		if _, err := setupBLS(cc, b.TempDir(), path); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(cc.GetNbConstraints()), "constraints")
}
