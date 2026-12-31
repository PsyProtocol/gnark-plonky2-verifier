package worker

import (
	"bytes"

	"encoding/binary"
	"encoding/json"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	gnarkgroth16 "github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/consensys/gnark/frontend"
	r1csbuilder "github.com/consensys/gnark/frontend/cs/r1cs"
)

type ceremonyToyCircuit struct {
	X    frontend.Variable
	Y, Z frontend.Variable `gnark:",public"`
	muls int
}

func (c *ceremonyToyCircuit) Define(api frontend.API) error {
	value := c.X
	for i := 0; i < c.muls; i++ {
		value = api.Mul(value, c.X)
	}
	api.AssertIsEqual(value, c.Y)
	api.AssertIsEqual(api.Add(c.X, 1), c.Z)
	return nil
}

const ceremonyToyMuls = 9

func ceremonyToyAssignment() *ceremonyToyCircuit {
	expected := new(big.Int).Exp(big.NewInt(3), big.NewInt(ceremonyToyMuls+1), nil)
	return &ceremonyToyCircuit{X: 3, Y: expected, Z: 4, muls: ceremonyToyMuls}
}

// writePtauFile serializes a fresh Phase 1 contribution into the snarkjs ptau
// layout; coordinates are written as little-endian Montgomery limbs, which is
// the encoding ReadBLS381Phase1 decodes.
func writePtauFile(t *testing.T, path string, power int) {
	t.Helper()
	initial := mpcsetup.NewPhase1(1 << power)
	initial.Contribute()
	phase1 := initial.Seal([]byte("test"))
	writePtauFileFromPhase1(t, path, power, &phase1)
}

func writePtauFileFromPhase1(t *testing.T, path string, power int, phase1 *mpcsetup.SrsCommons) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	writeU32 := func(v uint32) {
		if err := binary.Write(f, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	writeU64 := func(v uint64) {
		if err := binary.Write(f, binary.LittleEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	writeElement := func(e *fp.Element) {
		for i := 0; i < len(e); i++ {
			writeU64(e[i])
		}
	}
	writeG1 := func(p *curve.G1Affine) {
		writeElement(&p.X)
		writeElement(&p.Y)
	}
	writeG2 := func(p *curve.G2Affine) {
		for _, e := range []*fp.Element{&p.X.A0, &p.X.A1, &p.Y.A0, &p.Y.A1} {
			writeElement(e)
		}
	}
	if _, err := f.WriteString("ptau"); err != nil {
		t.Fatal(err)
	}
	writeU32(1)
	writeU32(6)
	n := 1 << power
	writeU32(1)
	writeU64(fp.Bytes + 12)
	writeU32(fp.Bytes)
	var modulusBytes [fp.Bytes]byte
	fp.Modulus().FillBytes(modulusBytes[:])
	for i := 0; i < fp.Bytes/2; i++ {
		modulusBytes[i], modulusBytes[fp.Bytes-1-i] = modulusBytes[fp.Bytes-1-i], modulusBytes[i]
	}
	if _, err := f.Write(modulusBytes[:]); err != nil {
		t.Fatal(err)
	}
	writeU32(uint32(power))
	writeU32(uint32(power))
	writeU32(2)
	writeU64(uint64((2*n - 1) * curve.SizeOfG1AffineUncompressed))
	for i := range phase1.G1.Tau {
		writeG1(&phase1.G1.Tau[i])
	}
	writeU32(3)
	writeU64(uint64(n * curve.SizeOfG2AffineUncompressed))
	for i := range phase1.G2.Tau {
		writeG2(&phase1.G2.Tau[i])
	}
	writeU32(4)
	writeU64(uint64(n * curve.SizeOfG1AffineUncompressed))
	for i := range phase1.G1.AlphaTau {
		writeG1(&phase1.G1.AlphaTau[i])
	}
	writeU32(5)
	writeU64(uint64(n * curve.SizeOfG1AffineUncompressed))
	for i := range phase1.G1.BetaTau {
		writeG1(&phase1.G1.BetaTau[i])
	}
	writeU32(6)
	writeU64(curve.SizeOfG2AffineUncompressed)
	writeG2(&phase1.G2.Beta)
}

func copyCeremonyFile(t *testing.T, from, to string) {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCeremonyChainFlow(t *testing.T) {
	dir := t.TempDir()
	circuitPath := filepath.Join(dir, "circuit_groth16.bin")
	ptauPath := filepath.Join(dir, "phase1.ptau")
	transcriptDir := filepath.Join(dir, "transcript")
	contributorA := filepath.Join(dir, "contributor-a")
	contributorB := filepath.Join(dir, "contributor-b")
	keystoreOut := filepath.Join(dir, "keystore")

	cs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1csbuilder.NewBuilder, &ceremonyToyCircuit{muls: ceremonyToyMuls})
	if err != nil {
		t.Fatal(err)
	}
	if cs.GetNbConstraints() < 2 {
		t.Fatalf("toy circuit has %d constraints; at least two are required", cs.GetNbConstraints())
	}
	if err := WriteCircuit(cs, circuitPath); err != nil {
		t.Fatal(err)
	}
	writePtauFile(t, ptauPath, bits.Len(uint(cs.GetNbConstraints()-1)))

	ptauSha256, _, err := sha256File(ptauPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := CeremonyInspectPtau(ptauPath, ptauSha256, 0); err != nil {
		t.Fatal(err)
	}
	if err := CeremonyInspectPtau(ptauPath, "0000000000000000000000000000000000000000000000000000000000000000", 0); err == nil {
		t.Fatal("inspect accepted a wrong pinned digest")
	}

	if err := CeremonyInit(circuitPath, ptauPath, transcriptDir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(contributorA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(contributorB, 0o755); err != nil {
		t.Fatal(err)
	}

	responseA := filepath.Join(transcriptDir, "response_0001.bin")
	responseB := filepath.Join(transcriptDir, "response_0002.bin")
	localA := filepath.Join(contributorA, "challenge_0000.bin")
	localB := filepath.Join(contributorB, "response_0001.bin")
	copyCeremonyFile(t, filepath.Join(transcriptDir, "challenge_0000.bin"), localA)
	if _, err := CeremonyContribute(localA, responseA); err != nil {
		t.Fatal(err)
	}
	copyCeremonyFile(t, responseA, localB)
	if _, err := CeremonyContribute(localB, responseB); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(responseB + ".receipt.json"); err != nil {
		t.Fatalf("contribution receipt is missing: %v", err)
	}

	if err := CeremonyVerify(transcriptDir, ptauPath, circuitPath, false); err != nil {
		t.Fatal(err)
	}
	if err := CeremonyVerify(transcriptDir, ptauPath, circuitPath, true); err != nil {
		t.Fatal(err)
	}
	transcript, err := readCeremonyTranscript(transcriptDir)
	if err != nil {
		t.Fatal(err)
	}
	if transcript.ContributionCount != 2 || len(transcript.Contributions) != 2 {
		t.Fatalf("recorded %d contributions, expected 2", transcript.ContributionCount)
	}

	original, err := os.ReadFile(responseB)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(original)
	tampered[len(tampered)/2] ^= 0x01
	if err := os.WriteFile(responseB, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CeremonyVerify(transcriptDir, "", "", false); err == nil {
		t.Fatal("a tampered contribution was accepted")
	}
	if err := os.WriteFile(responseB, original, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := CeremonyExport(transcriptDir, ptauPath, circuitPath, keystoreOut); err != nil {
		t.Fatal(err)
	}

	loadedCs, err := ReadCircuit(ecc.BLS12_381, filepath.Join(keystoreOut, CIRCUIT_PATH))
	if err != nil {
		t.Fatal(err)
	}
	loadedPk, err := ReadProvingKey(ecc.BLS12_381, filepath.Join(keystoreOut, PK_PATH))
	if err != nil {
		t.Fatal(err)
	}
	loadedVk, err := ReadVerifyingKey(ecc.BLS12_381, filepath.Join(keystoreOut, VK_PATH))
	if err != nil {
		t.Fatal(err)
	}
	assignment := ceremonyToyAssignment()
	witness, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	publicWitness, err := witness.Public()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := gnarkgroth16.Prove(loadedCs, loadedPk, witness)
	if err != nil {
		t.Fatal(err)
	}
	if err := gnarkgroth16.Verify(proof, loadedVk, publicWitness); err != nil {
		t.Fatalf("real groth16 proof against exported keys failed: %v", err)
	}
}

func TestCeremonyChainFilesRejectsGaps(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ceremonyChainFiles(dir); err == nil {
		t.Fatal("chain listing accepted a directory without a challenge")
	}
	if err := os.WriteFile(filepath.Join(dir, "challenge_0000.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "response_0002.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ceremonyChainFiles(dir); err == nil {
		t.Fatal("chain listing accepted a numbering gap")
	}
}

func buildCeremonyToyTranscript(t *testing.T, dir string) (circuitPath, ptauPath, transcriptDir string) {
	t.Helper()
	circuitPath = filepath.Join(dir, "circuit_groth16.bin")
	ptauPath = filepath.Join(dir, "phase1.ptau")
	transcriptDir = filepath.Join(dir, "transcript")
	cs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1csbuilder.NewBuilder, &ceremonyToyCircuit{muls: ceremonyToyMuls})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteCircuit(cs, circuitPath); err != nil {
		t.Fatal(err)
	}
	writePtauFile(t, ptauPath, bits.Len(uint(cs.GetNbConstraints()-1)))
	if err := CeremonyInit(circuitPath, ptauPath, transcriptDir); err != nil {
		t.Fatal(err)
	}
	return circuitPath, ptauPath, transcriptDir
}

func TestCeremonyExportBinding(t *testing.T) {
	dir := t.TempDir()
	circuitPath, ptauPath, transcriptDir := buildCeremonyToyTranscript(t, dir)
	ptauOtherPath := filepath.Join(dir, "phase1_other.ptau")
	transcriptOtherDir := filepath.Join(dir, "transcript_other")
	transcriptEmptyDir := filepath.Join(dir, "transcript_empty")
	cs, err := ReadCircuit(ecc.BLS12_381, circuitPath)
	if err != nil {
		t.Fatal(err)
	}
	writePtauFile(t, ptauOtherPath, bits.Len(uint(cs.GetNbConstraints()-1)))
	if err := CeremonyInit(circuitPath, ptauOtherPath, transcriptOtherDir); err != nil {
		t.Fatal(err)
	}
	if err := CeremonyInit(circuitPath, ptauPath, transcriptEmptyDir); err != nil {
		t.Fatal(err)
	}
	if err := CeremonyInit(circuitPath, ptauPath, transcriptEmptyDir); err == nil {
		t.Fatal("init accepted a directory that already holds ceremony artifacts")
	}

	responseA := filepath.Join(transcriptDir, "response_0001.bin")
	responseB := filepath.Join(transcriptDir, "response_0002.bin")
	localChallenge := filepath.Join(dir, "challenge_local.bin")
	copyCeremonyFile(t, filepath.Join(transcriptDir, "challenge_0000.bin"), localChallenge)
	if _, err := CeremonyContribute(localChallenge, responseA); err != nil {
		t.Fatal(err)
	}
	if _, err := CeremonyContribute(responseA, responseB); err != nil {
		t.Fatal(err)
	}

	if _, err := CeremonyContribute(localChallenge, localChallenge); err == nil {
		t.Fatal("contribute accepted identical challenge and response paths")
	}

	keystoreOut := filepath.Join(dir, "keystore_empty")
	if err := CeremonyExport(transcriptEmptyDir, ptauPath, circuitPath, keystoreOut); err == nil {
		t.Fatal("export accepted a transcript with zero contributions")
	}
	keystoreOut = filepath.Join(dir, "keystore_wrong_pins")
	if err := CeremonyExport(transcriptDir, ptauOtherPath, circuitPath, keystoreOut); err == nil {
		t.Fatal("export accepted a ptau that did not produce the transcript")
	}

	localChallengeOther := filepath.Join(dir, "challenge_other_local.bin")
	copyCeremonyFile(t, filepath.Join(transcriptOtherDir, "challenge_0000.bin"), localChallengeOther)
	if _, err := CeremonyContribute(localChallengeOther, filepath.Join(transcriptOtherDir, "response_0001.bin")); err != nil {
		t.Fatal(err)
	}

	transcriptOtherRaw, err := os.ReadFile(filepath.Join(transcriptOtherDir, CeremonyTranscriptPath))
	if err != nil {
		t.Fatal(err)
	}
	ptauSha256, _, err := sha256File(ptauPath)
	if err != nil {
		t.Fatal(err)
	}
	var transcriptOther CeremonyTranscript
	if err := json.Unmarshal(transcriptOtherRaw, &transcriptOther); err != nil {
		t.Fatal(err)
	}
	transcriptOther.PtauSha256 = ptauSha256
	lyingTranscript, err := json.MarshalIndent(&transcriptOther, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(transcriptOtherDir, CeremonyTranscriptPath), lyingTranscript, 0o644); err != nil {
		t.Fatal(err)
	}
	keystoreOut = filepath.Join(dir, "keystore_lying_pins")
	if err := CeremonyExport(transcriptOtherDir, ptauPath, circuitPath, keystoreOut); err == nil {
		t.Fatal("export accepted a transcript whose files do not derive from the pinned ptau")
	}

	responseFork := filepath.Join(dir, "response_fork.bin")
	if _, err := CeremonyContribute(localChallenge, responseFork); err != nil {
		t.Fatal(err)
	}
	originalB, err := os.ReadFile(responseB)
	if err != nil {
		t.Fatal(err)
	}
	copyCeremonyFile(t, responseFork, responseB)
	if err := CeremonyVerify(transcriptDir, "", "", false); err == nil {
		t.Fatal("verify accepted a mid-chain response contributed from an earlier state")
	}
	if err := os.WriteFile(responseB, originalB, 0o644); err != nil {
		t.Fatal(err)
	}

	forgedLen := bytes.Clone(originalB)
	binary.BigEndian.PutUint32(forgedLen[2+curve.SizeOfG1AffineCompressed:], 0xFFFFFFFF)
	forgedPath := filepath.Join(dir, "forged_response.bin")
	if err := os.WriteFile(forgedPath, forgedLen, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadPhase2State(forgedPath); err == nil {
		t.Fatal("a forged slice length prefix was accepted")
	}
}

func TestCheckInitialPublicKeyRejectsForeignDeltaKey(t *testing.T) {
	_, _, g1, g2 := curve.Generators()
	state := &mpcsetup.Phase2{}
	state.Parameters.G1.Delta = g1
	state.Parameters.G2.Delta = g2
	state.Contribute()
	state.Parameters.G1.Delta = g1
	state.Parameters.G2.Delta = g2
	state.Challenge = nil
	if err := checkInitialPublicKey(state); err == nil {
		t.Fatal("nonempty initial update proof was accepted")
	}
}

// writeMutatedResponse serializes a modified v0.16 state.
func writeMutatedResponse(t *testing.T, sourcePath, targetPath string, mutate func(*mpcsetup.Phase2)) {
	t.Helper()
	state, _, err := loadPhase2State(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	mutate(state)
	var encoded bytes.Buffer
	if _, err := state.WriteTo(&encoded); err != nil {
		t.Fatal(err)
	}
	body := encoded.Bytes()

	if err := os.WriteFile(targetPath, body, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCeremonyVerifyRejectsDegenerateContributions(t *testing.T) {
	dir := t.TempDir()
	_, _, transcriptDir := buildCeremonyToyTranscript(t, dir)
	challengePath := filepath.Join(transcriptDir, ceremonyChallengeName)
	responsePath := filepath.Join(transcriptDir, "response_0001.bin")

	writeMutatedResponse(t, challengePath, responsePath, func(state *mpcsetup.Phase2) {
		state.Parameters.G1.Delta = curve.G1Affine{}
		state.Parameters.G2.Delta = curve.G2Affine{}
	})
	err := CeremonyVerify(transcriptDir, "", "", false)
	if err == nil || !strings.Contains(err.Error(), "neutral element") {
		t.Fatalf("degenerate contribution accepted or wrong error: %v", err)
	}

	writeMutatedResponse(t, challengePath, responsePath, func(state *mpcsetup.Phase2) {
		state.Parameters.G1.Delta = curve.G1Affine{}
		state.Parameters.G2.Delta = curve.G2Affine{}
		for i := range state.Parameters.G1.PKK {
			state.Parameters.G1.PKK[i] = curve.G1Affine{}
		}
		for i := range state.Parameters.G1.Z {
			state.Parameters.G1.Z[i] = curve.G1Affine{}
		}
	})
	err = CeremonyVerify(transcriptDir, "", "", false)
	if err == nil || !strings.Contains(err.Error(), "neutral element") {
		t.Fatalf("fully neutralized contribution accepted or wrong error: %v", err)
	}

	state, _, err := loadPhase2State(challengePath)
	if err != nil {
		t.Fatal(err)
	}
	state.Contribute()
	neutralizedLZ := *state
	for i := range neutralizedLZ.Parameters.G1.PKK {
		neutralizedLZ.Parameters.G1.PKK[i] = curve.G1Affine{}
	}
	for i := range neutralizedLZ.Parameters.G1.Z {
		neutralizedLZ.Parameters.G1.Z[i] = curve.G1Affine{}
	}
	var encoded bytes.Buffer
	if _, err := neutralizedLZ.WriteTo(&encoded); err != nil {
		t.Fatal(err)
	}
	body := encoded.Bytes()

	if err := os.WriteFile(responsePath, body, 0o644); err != nil {
		t.Fatal(err)
	}
	err = CeremonyVerify(transcriptDir, "", "", false)
	if err == nil || !strings.Contains(err.Error(), "verify response_0001.bin against challenge_0000.bin") {
		t.Fatalf("neutralized L/Z with honest key accepted or wrong error: %v", err)
	}
	if err := os.Remove(responsePath); err != nil {
		t.Fatal(err)
	}

	writeMutatedResponse(t, challengePath, responsePath, func(state *mpcsetup.Phase2) {
		state.Parameters.G1.Z = state.Parameters.G1.Z[:len(state.Parameters.G1.Z)-1]
	})
	err = CeremonyVerify(transcriptDir, "", "", false)
	if err == nil || !strings.Contains(err.Error(), "L/Z lengths") {
		t.Fatalf("length-mismatched contribution accepted or wrong error: %v", err)
	}
}

func TestCeremonyEncodingComparison(t *testing.T) {
	raw := phase2Encoding("abcdef")
	if n, err := raw.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("matching prefix: %d, %v", n, err)
	}
	for _, wrong := range []string{"deg", "defg"} {
		if _, err := raw.Write([]byte(wrong)); err == nil {
			t.Fatal("accepted mismatched or oversized encoding")
		}
	}
	if _, err := raw.Write([]byte("def")); err != nil || len(raw) != 0 {
		t.Fatal("canonical encoding did not consume the input exactly")
	}
}

func TestCeremonyContributeReusesBuffer(t *testing.T) {
	_, _, dir := buildCeremonyToyTranscript(t, t.TempDir())
	input, err := os.ReadFile(filepath.Join(dir, ceremonyChallengeName))
	if err != nil {
		t.Fatal(err)
	}
	size := len(input) + 32
	buf := make([]byte, size)
	for i := 0; i < 2; i++ {
		copy(buf, input)
		if _, err := ContributePhase2Into(input, buf[:0:size-1]); err == nil {
			t.Fatal("accepted a short output buffer")
		}
		if !bytes.Equal(buf[:len(input)], input) {
			t.Fatal("short buffer was modified")
		}
		response, err := ContributePhase2Into(buf[:len(input)], buf)
		if err != nil {
			t.Fatal(err)
		}
		if len(response) != size || &response[0] != &buf[0] {
			t.Fatal("response did not reuse the provided buffer")
		}
		if err := VerifyPhase2(input, response); err != nil {
			t.Fatal(err)
		}
		input = bytes.Clone(response)
	}
}

func TestCeremonyContributeProtectsOutputs(t *testing.T) {
	dir := t.TempDir()
	_, _, transcriptDir := buildCeremonyToyTranscript(t, dir)
	challengePath := filepath.Join(transcriptDir, ceremonyChallengeName)
	responsePath := filepath.Join(dir, "response_0001.bin")

	symlinkPath := filepath.Join(dir, "challenge_alias.bin")
	if err := os.Symlink(challengePath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := CeremonyContribute(challengePath, symlinkPath); err == nil {
		t.Fatal("contribute accepted a symlink response resolving to the challenge")
	}
	uncleanPath := dir + "/./challenge_alias.bin"
	if _, err := CeremonyContribute(challengePath, uncleanPath); err == nil {
		t.Fatal("contribute accepted a differently spelled path resolving to the challenge")
	}
	hardlinkPath := filepath.Join(dir, "challenge_link.bin")
	if err := os.Link(challengePath, hardlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := CeremonyContribute(challengePath, hardlinkPath); err == nil {
		t.Fatal("contribute accepted a hardlink response resolving to the challenge")
	}

	receipt, err := CeremonyContribute(challengePath, responsePath)
	if err != nil {
		t.Fatal(err)
	}
	digest, _, err := sha256File(responsePath)
	if err != nil || digest != receipt.ResponseSha256 {
		t.Fatalf("streamed response digest differs from the file: %v", err)
	}
	if _, err := os.Stat(responsePath + ceremonyReceiptSuffix); err != nil {
		t.Fatalf("contribution receipt is missing: %v", err)
	}
	if _, err := CeremonyContribute(challengePath, responsePath); err == nil {
		t.Fatal("contribute overwrote an existing response")
	}

	responsePath2 := filepath.Join(dir, "response_0002.bin")
	if err := os.WriteFile(responsePath2+ceremonyReceiptSuffix, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CeremonyContribute(challengePath, responsePath2); err == nil {
		t.Fatal("contribute accepted an existing receipt path")
	}
	if _, err := os.Stat(responsePath2); err == nil {
		t.Fatal("a rejected receipt write left the response file behind")
	}
}

// overwritePtauPoint copies the 96-byte encoding of sourceIndex over
// victimIndex inside one G1 section of a raw ptau file: a valid subgroup
// point that still breaks the successor chain.
func overwritePtauPoint(t *testing.T, path string, sectionOffset, victimIndex, sourceIndex int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	copy(raw[sectionOffset+curve.SizeOfG1AffineUncompressed*victimIndex:sectionOffset+curve.SizeOfG1AffineUncompressed*(victimIndex+1)],
		raw[sectionOffset+curve.SizeOfG1AffineUncompressed*sourceIndex:sectionOffset+curve.SizeOfG1AffineUncompressed*(sourceIndex+1)])
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCeremonyInspectPtauFullPrefix(t *testing.T) {
	dir := t.TempDir()
	const power = 9
	ptauPath := filepath.Join(dir, "phase1.ptau")
	writePtauFile(t, ptauPath, power)
	if err := CeremonyInspectPtau(ptauPath, "", power); err != nil {
		t.Fatal(err)
	}
	if err := CeremonyInspectPtau(ptauPath, "", power+1); err == nil {
		t.Fatal("inspect accepted a domain power above the file power")
	}

	// Section offsets in the writePtauFile layout: tau_g1 starts at 96,
	// tau_g2 follows after (2n-1) G1 points plus a 12-byte section header,
	// alpha_tau_g1 after n G2 points plus another header.
	n := 1 << power
	alphaOffset := 96 + 96*(2*n-1) + 12 + 192*n + 12

	// Index 300 lies beyond the 256-point prefix a power-8 spot check would
	// cover, so only a full-range check catches these corruptions.
	tauTampered := filepath.Join(dir, "tau_tampered.ptau")
	copyCeremonyFile(t, ptauPath, tauTampered)
	overwritePtauPoint(t, tauTampered, 96, 300, 301)
	err := CeremonyInspectPtau(tauTampered, "", power)
	if err == nil || !strings.Contains(err.Error(), "tau powers in G1 are not a successor chain") {
		t.Fatalf("corrupted tau power beyond the power-8 prefix accepted or wrong error: %v", err)
	}

	alphaTampered := filepath.Join(dir, "alpha_tampered.ptau")
	copyCeremonyFile(t, ptauPath, alphaTampered)
	overwritePtauPoint(t, alphaTampered, alphaOffset, 300, 301)
	err = CeremonyInspectPtau(alphaTampered, "", power)
	if err == nil || !strings.Contains(err.Error(), "alpha tau powers are not a successor chain") {
		t.Fatalf("corrupted alpha tau power beyond the power-8 prefix accepted or wrong error: %v", err)
	}
}

// TestCeremonyInspectPtauRejectsNeutralParameters covers the degenerate
// all-zero ptau: every affine (0,0) passes IsOnCurve and IsInSubGroup, and
// e(0, ·) == e(·, 0) == 1 makes every pairing identity trivially hold, so
// rejection must come from the neutral-element and generator checks.
func TestCeremonyInspectPtauRejectsNeutralParameters(t *testing.T) {
	dir := t.TempDir()
	const power = 4
	seed := mpcsetup.NewPhase1(1 << power).Seal([]byte("test"))
	neutral := mpcsetup.SrsCommons{}
	neutral.G1.Tau = make([]curve.G1Affine, len(seed.G1.Tau))
	neutral.G1.AlphaTau = make([]curve.G1Affine, len(seed.G1.AlphaTau))
	neutral.G1.BetaTau = make([]curve.G1Affine, len(seed.G1.BetaTau))
	neutral.G2.Tau = make([]curve.G2Affine, len(seed.G2.Tau))

	allZeroPath := filepath.Join(dir, "all_zero.ptau")
	writePtauFileFromPhase1(t, allZeroPath, power, &neutral)
	err := CeremonyInspectPtau(allZeroPath, "", power)
	if err == nil || !strings.Contains(err.Error(), "invalid G1 point") {
		t.Fatalf("all-zero ptau accepted or wrong error: %v", err)
	}

	honestPath := filepath.Join(dir, "honest.ptau")
	writePtauFile(t, honestPath, power)
	neutralSplice := filepath.Join(dir, "neutral_splice.ptau")
	copyCeremonyFile(t, honestPath, neutralSplice)
	raw, err := os.ReadFile(neutralSplice)
	if err != nil {
		t.Fatal(err)
	}
	zeroPoint := make([]byte, 96)
	copy(raw[96+96*5:96+96*6], zeroPoint)
	if err := os.WriteFile(neutralSplice, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	err = CeremonyInspectPtau(neutralSplice, "", power)
	if err == nil || !strings.Contains(err.Error(), "section 2: point 5: invalid G1 point") {
		t.Fatalf("single neutral tau power accepted or wrong error: %v", err)
	}
}

// TestCompileCircuitJSON uses a real fixture supplied by the integration runner.
func TestCompileCircuitJSON(t *testing.T) {
	fixture := os.Getenv("PSY_COMPILE_FIXTURE")
	if fixture == "" {
		t.Skip("set PSY_COMPILE_FIXTURE to a real Plonky2 fixture directory")
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(fixture, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	common := read("common_circuit_data.json")
	metadata, err := types.ParseCommonCircuitData(common)
	if err != nil {
		t.Fatal(err)
	}
	compile := CompileCircuitJSON
	if metadata.TranscriptVersion == types.BN254PoseidonV1 || metadata.TranscriptVersion == "" {
		compile = CompileCircuitJSONBN254
	}
	proof := read("proof_with_public_inputs.json")
	verifier := read("verifier_only_circuit_data.json")
	output := filepath.Join(t.TempDir(), "compiled")
	if err := compile(common, proof, verifier, output); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{CIRCUIT_PATH, "common_circuit_data.json", "proof_with_public_inputs.json", "verifier_only_circuit_data.json", "sha256sums.json"} {
		info, err := os.Stat(filepath.Join(output, name))
		if err != nil || info.Size() == 0 {
			t.Fatalf("missing compile output %s: %v", name, err)
		}
	}
	for _, name := range []string{PK_PATH, VK_PATH} {
		if _, err := os.Stat(filepath.Join(output, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected key %s: %v", name, err)
		}
	}
	original, _, err := sha256File(filepath.Join(output, CIRCUIT_PATH))
	if err != nil {
		t.Fatal(err)
	}
	if err := compile(common, proof, verifier, output); err == nil {
		t.Fatal("compilation overwrote existing output")
	}
	after, _, err := sha256File(filepath.Join(output, CIRCUIT_PATH))
	if err != nil || original != after {
		t.Fatal("existing R1CS changed")
	}
}

func TestCeremonyRustFixture(t *testing.T) {
	output := os.Getenv("PSY_PHASE2_FIXTURE_OUT")
	if output == "" {
		t.Skip("set PSY_PHASE2_FIXTURE_OUT for Rust FFI integration")
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		t.Fatal(err)
	}
	buildCeremonyToyTranscript(t, output)
}

func TestCeremonyRustExportedKeys(t *testing.T) {
	output := os.Getenv("PSY_PHASE2_FIXTURE_OUT")
	if output == "" {
		t.Skip("set PSY_PHASE2_FIXTURE_OUT after Rust FFI integration")
	}
	keys := filepath.Join(output, "rust-keys")
	ccs, err := ReadCircuit(ecc.BLS12_381, filepath.Join(keys, CIRCUIT_PATH))
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ReadProvingKey(ecc.BLS12_381, filepath.Join(keys, PK_PATH))
	if err != nil {
		t.Fatal(err)
	}
	vk, err := ReadVerifyingKey(ecc.BLS12_381, filepath.Join(keys, VK_PATH))
	if err != nil {
		t.Fatal(err)
	}
	witness, err := frontend.NewWitness(ceremonyToyAssignment(), ecc.BLS12_381.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := gnarkgroth16.Prove(ccs, pk, witness)
	if err != nil {
		t.Fatal(err)
	}
	public, err := witness.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := gnarkgroth16.Verify(proof, vk, public); err != nil {
		t.Fatal(err)
	}
}
