//go:build js && wasm

package main

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/cf/gnark-plonky2-verifier/worker"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/stretchr/testify/require"
)

func encode(t *testing.T, state *mpcsetup.Phase2) []byte {
	t.Helper()
	var b bytes.Buffer
	_, err := state.WriteTo(&b)
	require.NoError(t, err)
	return b.Bytes()
}

func TestBatchTransition(t *testing.T) {
	var state mpcsetup.Phase2
	_, _, g1, g2 := curve.Generators()
	state.Parameters.G1.Delta = g1
	state.Parameters.G2.Delta = g2
	var twice curve.G1Affine
	twice.Double(&g1)
	state.Parameters.G1.PKK = []curve.G1Affine{g1, twice, {}}
	state.Parameters.G1.Z = []curve.G1Affine{twice, g1}
	for range 2 {
		original := encode(t, &state)
		digest := sha256.Sum256(original)
		pkk, z := state.Parameters.G1.PKK, state.Parameters.G1.Z
		state.Parameters.G1.PKK, state.Parameters.G1.Z = nil, nil
		var leader, helper participant
		pk, err := helper.publicKey()
		require.NoError(t, err)
		metadata, envelopes, err := leader.start(encode(t, &state), digest[:], [][]byte{pk})
		require.NoError(t, err)
		require.NoError(t, helper.accept(envelopes[0], digest[:]))
		require.Error(t, helper.accept(envelopes[0], digest[:]))
		_, err = state.ReadFrom(bytes.NewReader(metadata))
		require.NoError(t, err)
		for i, points := range [][]curve.G1Affine{pkk, z} {
			var b bytes.Buffer
			for j := range points {
				raw := points[j].Bytes()
				b.Write(raw[:])
			}
			require.NoError(t, []*participant{&leader, &helper}[i].scale(b.Bytes()))
			for j := range points {
				_, err = points[j].SetBytes(b.Next(width))
				require.NoError(t, err)
			}
		}
		state.Parameters.G1.PKK, state.Parameters.G1.Z = pkk, z
		leader.clear()
		helper.clear()
		require.NoError(t, worker.VerifyPhase2(original, encode(t, &state)))
	}
}

func TestBatchRejectsInvalidInput(t *testing.T) {
	_, _, g1, g2 := curve.Generators()
	var state mpcsetup.Phase2
	state.Parameters.G1.Delta, state.Parameters.G2.Delta = g1, g2
	compact := encode(t, &state)
	digest := sha256.Sum256(compact)
	var leader, helper, other participant
	good := g1.Bytes()
	require.Error(t, helper.scale(good[:]))
	_, _, err := leader.start(compact[:len(compact)-1], digest[:], nil)
	require.Error(t, err)
	pk, err := helper.publicKey()
	require.NoError(t, err)
	second, err := other.publicKey()
	require.NoError(t, err)
	_, envelopes, err := leader.start(compact, digest[:], [][]byte{pk, second})
	require.NoError(t, err)
	envelopes[0][0] ^= 1
	require.Error(t, helper.accept(envelopes[0], digest[:]))
	digest[0] ^= 1
	require.Error(t, other.accept(envelopes[1], digest[:]))
	_, _, err = leader.start(compact, digest[:], nil)
	require.Error(t, err)
	bad := curve.GeneratePointNotInG1(fp.NewElement(123))
	var affine curve.G1Affine
	affine.FromJacobian(&bad)
	invalidPoint := affine.Bytes()
	for _, block := range [][]byte{nil, good[:width-1], invalidPoint[:], g1.Marshal(), make([]byte, (maxPoints+1)*width)} {
		require.Error(t, leader.scale(block))
	}
	leader.clear()
	require.Error(t, leader.scale(good[:]))
}
