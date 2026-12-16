package worker

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func TestBLS381StoreCache(t *testing.T) {
	dir := t.TempDir()
	defer blsStores.Delete(dir)
	r, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &blsExample{})
	if err != nil {
		t.Fatal(err)
	}
	cc := r.(*cs.R1CS)
	hot, err := setupBLS(cc, dir, "")
	if err != nil || hot.cc != cc {
		t.Fatalf("setup did not return its circuit: %v", err)
	}
	if _, ok := blsStores.Load(dir); ok {
		t.Fatal("setup-only directory retained in prover cache")
	}
	var encoded bytes.Buffer
	if _, err = hot.pk.WriteTo(&encoded); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PK_PATH)
	onDisk, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(encoded.Bytes(), onDisk) {
		t.Fatalf("PK encoding changed: %v", err)
	}
	if err := os.Rename(path, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBLS(dir); err == nil {
		t.Fatal("read missing PK")
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var stores [16]*blsStore
	start := make(chan struct{})
	for i := range stores {
		wg.Go(func() {
			<-start
			s, err := loadBLS(dir)
			if err != nil {
				t.Error(err)
				return
			}
			stores[i] = s
		})
	}
	close(start)
	wg.Wait()
	if stores[0] == nil || stores[0] == hot {
		t.Fatal("cold load did not read keys")
	}
	cached, err := loadBLS(dir + "/")
	if err != nil || cached != stores[0] {
		t.Fatalf("loaded store was not cached: %v", err)
	}
	for _, s := range stores {
		if s != stores[0] {
			t.Fatal("concurrent loads returned distinct stores")
		}
	}
}
