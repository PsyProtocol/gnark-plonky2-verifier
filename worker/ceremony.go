package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/bits"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/zilong-dai/gnark/backend/groth16/bn254/mpcsetup"
	csbn254 "github.com/zilong-dai/gnark/constraint/bn254"
)

const (
	ceremonyChallengeName   = "challenge_0000.bin"
	ceremonyResponsePattern = "response_%04d.bin"
	ceremonyReceiptSuffix   = ".receipt.json"
	// CeremonyEvaluationsPath and CeremonyTranscriptPath are the fixed artifact
	// names every ceremony participant and verifier agrees on.
	CeremonyEvaluationsPath = "evaluations.bin"
	CeremonyTranscriptPath  = "transcript.json"
)

// CeremonyTranscript is the advisory public record of one circuit's Phase 2
// contribution chain. Verification always recomputes everything from the
// challenge and response files; this record only pins the frozen inputs.
type CeremonyTranscript struct {
	CircuitSha256     string                       `json:"circuit_sha256"`
	Constraints       int                          `json:"constraints"`
	DomainPower       uint                         `json:"domain_power"`
	PtauSha256        string                       `json:"ptau_sha256"`
	PtauFilePower     uint32                       `json:"ptau_file_power"`
	InitialHash       string                       `json:"initial_contribution_hash"`
	ContributionCount int                          `json:"contribution_count"`
	Contributions     []CeremonyContributionRecord `json:"contributions"`
}

type CeremonyContributionRecord struct {
	File                 string                  `json:"file"`
	FileSha256           string                  `json:"file_sha256"`
	PrevContributionHash string                  `json:"prev_contribution_hash"`
	ContributionHash     string                  `json:"contribution_hash"`
	PublicKey            CeremonyPublicKeyRecord `json:"public_key"`
}

type CeremonyPublicKeyRecord struct {
	Sg  string `json:"sg"`
	Sxg string `json:"sxg"`
	Xr  string `json:"xr"`
}

// CeremonyReceipt is the local proof a contributor keeps that their δ entered
// the response file they produced.
type CeremonyReceipt struct {
	ChallengePath        string                  `json:"challenge_path"`
	ChallengeSha256      string                  `json:"challenge_sha256"`
	ResponsePath         string                  `json:"response_path"`
	ResponseSha256       string                  `json:"response_sha256"`
	PrevContributionHash string                  `json:"prev_contribution_hash"`
	ContributionHash     string                  `json:"contribution_hash"`
	PublicKey            CeremonyPublicKeyRecord `json:"public_key"`
}

type CeremonyKeystoreSums struct {
	Files                 map[string]string `json:"files"`
	CircuitSha256         string            `json:"circuit_sha256"`
	PtauSha256            string            `json:"ptau_sha256"`
	FinalContributionHash string            `json:"final_contribution_hash"`
}

func ceremonyDomainPower(r1cs *csbn254.R1CS) uint {
	return uint(bits.Len(uint(r1cs.GetNbConstraints() - 1)))
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

func ceremonyPublicKeyRecord(publicKey *mpcsetup.PublicKey) CeremonyPublicKeyRecord {
	return CeremonyPublicKeyRecord{
		Sg:  hex.EncodeToString(publicKey.SG.Marshal()),
		Sxg: hex.EncodeToString(publicKey.SXG.Marshal()),
		Xr:  hex.EncodeToString(publicKey.XR.Marshal()),
	}
}

// ceremonyMinimumDomainPower excludes the fork's InitPhase2 small-domain edge:
// below this power the optimized Lagrange path derives invalid keys (verified
// experimentally at power 2; powers 3 through 10 and the real circuits are
// unaffected).
const ceremonyMinimumDomainPower = 3

// checkPhase1Domain enforces the same Phase 1 capacity contract as
// SetupFromPhase1: the loaded ptau prefix must be exactly the R1CS domain.
func checkPhase1Domain(r1cs *csbn254.R1CS, phase1 *mpcsetup.Phase1) error {
	power := ceremonyDomainPower(r1cs)
	if power < ceremonyMinimumDomainPower {
		return fmt.Errorf("R1CS domain power %d is below the supported minimum %d", power, ceremonyMinimumDomainPower)
	}
	n := len(phase1.Parameters.G1.AlphaTau)
	if n == 0 || n&(n-1) != 0 || n != 1<<power {
		return fmt.Errorf("Phase1 capacity %d must equal the R1CS domain size", n)
	}
	if len(phase1.Parameters.G1.Tau) < 2*n-1 ||
		len(phase1.Parameters.G1.BetaTau) < n ||
		len(phase1.Parameters.G2.Tau) < n {
		return fmt.Errorf("Phase1 parameter sections have inconsistent capacities")
	}
	if n < r1cs.GetNbConstraints() {
		return fmt.Errorf("Phase1 capacity %d is smaller than R1CS constraint count %d", n, r1cs.GetNbConstraints())
	}
	return nil
}

// loadPhase2State decodes one contribution-chain file, checks that its
// embedded contribution hash covers the encoded content, and returns the file
// digest for transcript records. WriteTo appends the 32-byte hash after the
// hashed content, so the content hash can be recomputed without the fork's
// unexported hash method.
func loadPhase2State(path string) (*mpcsetup.Phase2, string, error) {
	if err := checkPhase2StateBounds(path); err != nil {
		return nil, "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	var state mpcsetup.Phase2
	_, err = state.ReadFrom(f)
	closeErr := f.Close()
	if err != nil {
		return nil, "", fmt.Errorf("decode %s: %w", path, err)
	}
	if closeErr != nil {
		return nil, "", closeErr
	}
	if len(state.Hash) != 32 {
		return nil, "", fmt.Errorf("%s: contribution hash is missing", path)
	}
	var encoded bytes.Buffer
	if _, err := state.WriteTo(&encoded); err != nil {
		return nil, "", err
	}
	body := encoded.Bytes()
	digest := sha256.Sum256(body[:len(body)-32])
	if !bytes.Equal(digest[:], state.Hash) {
		return nil, "", fmt.Errorf("%s: embedded contribution hash does not cover the file content", path)
	}
	fileSha256, _, err := sha256File(path)
	if err != nil {
		return nil, "", err
	}
	return &state, fileSha256, nil
}

// readU32BEAt reads one big-endian uint32 at the given file offset.
func readU32BEAt(path string, offset int64) (uint32, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var raw [4]byte
	if _, err := f.ReadAt(raw[:], offset); err != nil {
		return 0, fmt.Errorf("read %s at %d: %w", path, offset, err)
	}
	return binary.BigEndian.Uint32(raw[:]), nil
}

// checkPhase2StateBounds pre-validates the slice length prefixes of a Phase2
// state file: the fork's decoder allocates the declared slice length before
// reading elements, so a crafted prefix must be rejected against the real file
// size first. Layout: 160 bytes of fixed points (SG, SXG, XR, Delta G1), the
// L slice, the Z slice, Delta G2 (64), and the 32-byte contribution hash.
func checkPhase2StateBounds(path string) error {
	stat, err := os.Stat(path)
	if err != nil {
		return err
	}
	const fixedHeaderLen = 160
	lLen, err := readU32BEAt(path, fixedHeaderLen)
	if err != nil {
		return err
	}
	zLenOffset := int64(fixedHeaderLen) + 4 + 32*int64(lLen)
	zLen, err := readU32BEAt(path, zLenOffset)
	if err != nil {
		return err
	}
	expectedSize := zLenOffset + 4 + 32*int64(zLen) + 64 + 32
	if expectedSize != stat.Size() {
		return fmt.Errorf("%s: declared slice lengths imply %d bytes but the file has %d", path, expectedSize, stat.Size())
	}
	return nil
}

// checkEvaluationsBounds pre-validates the slice length prefixes of an
// evaluations file: three G1 slices (A, B, VKK) followed by one G2 slice (B).
func checkEvaluationsBounds(path string) error {
	stat, err := os.Stat(path)
	if err != nil {
		return err
	}
	aLen, err := readU32BEAt(path, 0)
	if err != nil {
		return err
	}
	bLen, err := readU32BEAt(path, 4+32*int64(aLen))
	if err != nil {
		return err
	}
	cLen, err := readU32BEAt(path, 8+32*int64(aLen+bLen))
	if err != nil {
		return err
	}
	dLen, err := readU32BEAt(path, 12+32*int64(aLen+bLen+cLen))
	if err != nil {
		return err
	}
	expectedSize := int64(16) + 32*int64(aLen+bLen+cLen) + 64*int64(dLen)
	if expectedSize != stat.Size() {
		return fmt.Errorf("%s: declared slice lengths imply %d bytes but the file has %d", path, expectedSize, stat.Size())
	}
	return nil
}

func writeCeremonyFile(writerTo io.WriterTo, path string) (string, int64, error) {
	f, err := os.Create(path)
	if err != nil {
		return "", 0, err
	}
	size, err := writerTo.WriteTo(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return "", 0, err
	}
	digest, _, err := sha256File(path)
	return digest, size, err
}

// writeCeremonyFileExclusive creates path with O_EXCL so a rerun can never
// truncate an existing contribution output; a failed write removes the partial
// file.
func writeCeremonyFileExclusive(writerTo io.WriterTo, path string) (string, int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", 0, fmt.Errorf("%s already exists: %w", path, err)
		}
		return "", 0, err
	}
	size, err := writerTo.WriteTo(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
		return "", 0, err
	}
	digest, _, err := sha256File(path)
	return digest, size, err
}

// CeremonyInit freezes one circuit's Phase 2 ceremony: it derives the initial
// challenge from the frozen R1CS and the public ptau and writes challenge,
// evaluations, and transcript record into outDir.
func CeremonyInit(r1csPath, ptauPath, outDir string) error {
	for _, name := range []string{ceremonyChallengeName, CeremonyEvaluationsPath, CeremonyTranscriptPath} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err == nil {
			return fmt.Errorf("refusing to overwrite existing ceremony artifact %s in %s; use a new output directory", name, outDir)
		}
	}
	ccs, err := ReadCircuit(ecc.BN254, r1csPath)
	if err != nil {
		return err
	}
	r1cs, ok := ccs.(*csbn254.R1CS)
	if !ok {
		return fmt.Errorf("circuit file is not a BN254 R1CS")
	}
	if len(r1cs.GetCommitments().CommitmentIndexes()) != 0 {
		return fmt.Errorf("Phase2 setup does not support R1CS commitments")
	}
	power := ceremonyDomainPower(r1cs)
	fmt.Printf("[ceremony] r1cs constraints=%d domain_power=%d\n", r1cs.GetNbConstraints(), power)
	transcriptPower, err := ptauFilePower(ptauPath)
	if err != nil {
		return err
	}

	started := time.Now()
	phase1, err := ReadPhase1(ptauPath, power)
	if err != nil {
		return err
	}
	if err := checkPhase1Domain(r1cs, phase1); err != nil {
		return err
	}
	if err := checkPtauPoints(phase1); err != nil {
		return err
	}
	if err := checkPtauPairings(phase1); err != nil {
		return err
	}
	fmt.Printf("[ceremony] phase1 prefix verified through domain power %d in %s\n", power, time.Since(started))

	started = time.Now()
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				fmt.Printf("[ceremony] init still running after %s\n", time.Since(started))
			case <-done:
				return
			}
		}
	}()
	initState, evaluations := mpcsetup.InitPhase2(r1cs, phase1)
	close(done)
	fmt.Printf("[ceremony] phase2 init complete in %s\n", time.Since(started))

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	challengeSha256, challengeSize, err := writeCeremonyFile(&initState, filepath.Join(outDir, ceremonyChallengeName))
	if err != nil {
		return err
	}
	evaluationsSha256, evaluationsSize, err := writeCeremonyFile(&evaluations, filepath.Join(outDir, CeremonyEvaluationsPath))
	if err != nil {
		return err
	}
	r1csSha256, _, err := sha256File(r1csPath)
	if err != nil {
		return err
	}
	ptauSha256, _, err := sha256File(ptauPath)
	if err != nil {
		return err
	}
	transcript := CeremonyTranscript{
		CircuitSha256:     r1csSha256,
		Constraints:       r1cs.GetNbConstraints(),
		DomainPower:       power,
		PtauSha256:        ptauSha256,
		PtauFilePower:     transcriptPower,
		InitialHash:       hex.EncodeToString(initState.Hash),
		ContributionCount: 0,
		Contributions:     []CeremonyContributionRecord{},
	}
	transcriptBytes, err := json.MarshalIndent(&transcript, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, CeremonyTranscriptPath), transcriptBytes, 0o644); err != nil {
		return err
	}
	fmt.Printf("[ceremony] challenge sha256=%s size=%d evaluations sha256=%s size=%d\n",
		challengeSha256, challengeSize, evaluationsSha256, evaluationsSize)
	fmt.Printf("[ceremony] initial contribution hash=%s\n", transcript.InitialHash)
	return nil
}

// CeremonyContribute applies one local δ contribution to a downloaded chain
// state and writes the response plus a local receipt. The δ never leaves the
// process and is sampled by the fork from the OS entropy source.
func CeremonyContribute(challengePath, responsePath string) (*CeremonyReceipt, error) {
	challengeStat, err := os.Stat(challengePath)
	if err != nil {
		return nil, err
	}
	if responseStat, statErr := os.Stat(responsePath); statErr == nil && os.SameFile(challengeStat, responseStat) {
		return nil, fmt.Errorf("response path resolves to the challenge file")
	}
	state, challengeSha256, err := loadPhase2State(challengePath)
	if err != nil {
		return nil, err
	}
	prevHash := hex.EncodeToString(state.Hash)
	started := time.Now()
	state.Contribute()
	fmt.Printf("[ceremony] contribution computed in %s\n", time.Since(started))

	responseSha256, _, err := writeCeremonyFileExclusive(state, responsePath)
	if err != nil {
		return nil, err
	}
	receipt := &CeremonyReceipt{
		ChallengePath:        challengePath,
		ChallengeSha256:      challengeSha256,
		ResponsePath:         responsePath,
		ResponseSha256:       responseSha256,
		PrevContributionHash: prevHash,
		ContributionHash:     hex.EncodeToString(state.Hash),
		PublicKey:            ceremonyPublicKeyRecord(&state.PublicKey),
	}
	receiptBytes, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		os.Remove(responsePath)
		return nil, err
	}
	receiptPath := responsePath + ceremonyReceiptSuffix
	receiptFile, err := os.OpenFile(receiptPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		os.Remove(responsePath)
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("receipt %s already exists: %w", receiptPath, err)
		}
		return nil, err
	}
	_, writeErr := receiptFile.Write(receiptBytes)
	if closeErr := receiptFile.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		os.Remove(receiptPath)
		os.Remove(responsePath)
		return nil, writeErr
	}
	return receipt, nil
}

// ceremonyChainFiles returns the ordered challenge and response files of a
// transcript directory and rejects gaps in the response numbering.
func ceremonyChainFiles(dir string) ([]string, error) {
	if _, err := os.Stat(filepath.Join(dir, ceremonyChallengeName)); err != nil {
		return nil, fmt.Errorf("missing %s in %s", ceremonyChallengeName, dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	indices := []int{}
	for _, entry := range entries {
		var index int
		if _, err := fmt.Sscanf(entry.Name(), "response_%d.bin", &index); err == nil &&
			entry.Name() == fmt.Sprintf(ceremonyResponsePattern, index) {
			indices = append(indices, index)
		}
	}
	sort.Ints(indices)
	files := []string{filepath.Join(dir, ceremonyChallengeName)}
	for want, index := range indices {
		if index != want+1 {
			return nil, fmt.Errorf("response numbering is not contiguous: expected %04d, found %04d", want+1, index)
		}
		files = append(files, filepath.Join(dir, fmt.Sprintf(ceremonyResponsePattern, index)))
	}
	return files, nil
}

type verifiedCeremonyChain struct {
	initialState *mpcsetup.Phase2
	finalState   *mpcsetup.Phase2
	records      []CeremonyContributionRecord
}

// checkContributionShape rejects degenerate responses before any pairing
// check: neutral contribution-key or delta points turn every pairing identity
// and would pass VerifyPhase2 vacuously, and L/Z lengths must carry over from
// the previous state. Individual L/Z points may legitimately be the neutral
// element, so they are not rejected here.
func checkContributionShape(previous, current *mpcsetup.Phase2) error {
	if current.PublicKey.SG.IsInfinity() || current.PublicKey.SXG.IsInfinity() || current.PublicKey.XR.IsInfinity() {
		return fmt.Errorf("contribution public key contains the neutral element")
	}
	if current.Parameters.G1.Delta.IsInfinity() || current.Parameters.G2.Delta.IsInfinity() {
		return fmt.Errorf("contribution delta is the neutral element")
	}
	if len(current.Parameters.G1.L) != len(previous.Parameters.G1.L) ||
		len(current.Parameters.G1.Z) != len(previous.Parameters.G1.Z) {
		return fmt.Errorf("contribution L/Z lengths do not match the previous state")
	}
	return nil
}

// verifyCeremonyChain streams the transcript: each response is loaded,
// shape-checked, and verified against its predecessor before the previous
// response is released, so only the initial and the current state stay
// resident regardless of the contribution count.
func verifyCeremonyChain(dir string) (*verifiedCeremonyChain, error) {
	files, err := ceremonyChainFiles(dir)
	if err != nil {
		return nil, err
	}
	initialState, _, err := loadPhase2State(files[0])
	if err != nil {
		return nil, err
	}
	previous := initialState
	chain := &verifiedCeremonyChain{initialState: initialState}
	started := time.Now()
	for i := 1; i < len(files); i++ {
		current, fileSha256, err := loadPhase2State(files[i])
		if err != nil {
			return nil, err
		}
		if err := checkContributionShape(previous, current); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(files[i]), err)
		}
		var verifyErr error
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					verifyErr = fmt.Errorf("contribution %d contains invalid points: %v", i, recovered)
				}
			}()
			verifyErr = mpcsetup.VerifyPhase2(previous, current)
		}()
		if verifyErr != nil {
			return nil, fmt.Errorf("verify %s against %s: %w", filepath.Base(files[i]), filepath.Base(files[i-1]), verifyErr)
		}
		chain.records = append(chain.records, CeremonyContributionRecord{
			File:                 filepath.Base(files[i]),
			FileSha256:           fileSha256,
			PrevContributionHash: hex.EncodeToString(previous.Hash),
			ContributionHash:     hex.EncodeToString(current.Hash),
			PublicKey:            ceremonyPublicKeyRecord(&current.PublicKey),
		})
		previous = current
	}
	fmt.Printf("[ceremony] verified %d contributions in %s\n", len(files)-1, time.Since(started))
	chain.finalState = previous
	return chain, nil
}

func readCeremonyTranscript(dir string) (*CeremonyTranscript, error) {
	raw, err := os.ReadFile(filepath.Join(dir, CeremonyTranscriptPath))
	if err != nil {
		return nil, err
	}
	var transcript CeremonyTranscript
	if err := json.Unmarshal(raw, &transcript); err != nil {
		return nil, err
	}
	return &transcript, nil
}

// CeremonyVerify checks a whole transcript directory: the response chain from
// the initial challenge, and, when ptau and r1cs are given, that the initial
// challenge and evaluations are exactly the ones the frozen inputs produce.
// With record=true the accepted contribution records are written back into
// transcript.json.
func CeremonyVerify(dir, ptauPath, r1csPath string, record bool) error {
	chain, err := verifyCeremonyChain(dir)
	if err != nil {
		return err
	}
	for i, contribution := range chain.records {
		fmt.Printf("[ceremony] contribution %d file=%s sha256=%s hash=%s\n",
			i+1, contribution.File, contribution.FileSha256[:16], contribution.ContributionHash)
	}

	transcript, err := readCeremonyTranscript(dir)
	if err != nil {
		return err
	}
	if transcript.InitialHash != hex.EncodeToString(chain.initialState.Hash) {
		return fmt.Errorf("transcript initial hash does not match %s", ceremonyChallengeName)
	}
	if ptauPath == "" && r1csPath == "" {
		fmt.Printf("[ceremony] WARNING: chain verified standalone; initial state is NOT bound to the ptau/r1cs pins\n")
	}
	if ptauPath != "" || r1csPath != "" {
		if ptauPath == "" || r1csPath == "" {
			return fmt.Errorf("ptau and r1cs must be provided together for init recomputation")
		}
		if err := verifyCeremonyInputs(dir, transcript, ptauPath, r1csPath, chain.initialState); err != nil {
			return err
		}
	}
	transcript.ContributionCount = len(chain.records)
	if record {
		transcript.Contributions = chain.records
		transcriptBytes, err := json.MarshalIndent(transcript, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, CeremonyTranscriptPath), transcriptBytes, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("[ceremony] final contribution hash=%s\n", hex.EncodeToString(chain.finalState.Hash))
	return nil
}

// checkInitialPublicKey validates the initial state's δ public key. The
// coordinator's InitPhase2 samples blinding randomness inside the public key,
// so it is not byte-reproducible; the key itself must still be the neutral
// δ=1 key bound to an empty challenge.
func checkInitialPublicKey(state *mpcsetup.Phase2) error {
	_, _, g1, g2 := curve.Generators()
	if !state.Parameters.G1.Delta.Equal(&g1) || !state.Parameters.G2.Delta.Equal(&g2) {
		return fmt.Errorf("initial state delta is not the neutral element")
	}
	if !state.PublicKey.SXG.Equal(&state.PublicKey.SG) {
		return fmt.Errorf("initial state public key does not commit to delta=1")
	}
	var keyBytes bytes.Buffer
	keyBytes.Write(state.PublicKey.SG.Marshal())
	keyBytes.Write(state.PublicKey.SXG.Marshal())
	expectedXR, err := curve.HashToG2(keyBytes.Bytes(), []byte{1})
	if err != nil {
		return err
	}
	if !state.PublicKey.XR.Equal(&expectedXR) {
		return fmt.Errorf("initial state public key is not bound to an empty challenge")
	}
	return nil
}

// verifyCeremonyInputs recomputes the whole initial state and evaluations from
// the pinned R1CS and ptau and compares them byte for byte with the
// transcript directory, transplanting the coordinator's validated public key
// into the recomputed state first.
func verifyCeremonyInputs(dir string, transcript *CeremonyTranscript, ptauPath, r1csPath string, initial *mpcsetup.Phase2) error {
	ptauSha256, _, err := sha256File(ptauPath)
	if err != nil {
		return err
	}
	if transcript.PtauSha256 != ptauSha256 {
		return fmt.Errorf("ptau sha256 %s does not match transcript %s", ptauSha256, transcript.PtauSha256)
	}
	r1csSha256, _, err := sha256File(r1csPath)
	if err != nil {
		return err
	}
	if transcript.CircuitSha256 != r1csSha256 {
		return fmt.Errorf("r1cs sha256 %s does not match transcript %s", r1csSha256, transcript.CircuitSha256)
	}
	ccs, err := ReadCircuit(ecc.BN254, r1csPath)
	if err != nil {
		return err
	}
	r1cs, ok := ccs.(*csbn254.R1CS)
	if !ok {
		return fmt.Errorf("circuit file is not a BN254 R1CS")
	}
	if r1cs.GetNbConstraints() != transcript.Constraints || ceremonyDomainPower(r1cs) != transcript.DomainPower {
		return fmt.Errorf("r1cs shape does not match the transcript record")
	}
	if transcript.DomainPower < ceremonyMinimumDomainPower {
		return fmt.Errorf("transcript domain power %d is below the supported minimum %d", transcript.DomainPower, ceremonyMinimumDomainPower)
	}
	phase1, err := ReadPhase1(ptauPath, transcript.DomainPower)
	if err != nil {
		return err
	}
	algebraStarted := time.Now()
	if err := checkPtauPoints(phase1); err != nil {
		return err
	}
	if err := checkPtauPairings(phase1); err != nil {
		return err
	}
	fmt.Printf("[ceremony] phase1 prefix verified through domain power %d in %s\n", transcript.DomainPower, time.Since(algebraStarted))
	started := time.Now()
	initState, evaluations := mpcsetup.InitPhase2(r1cs, phase1)
	fmt.Printf("[ceremony] init recomputed in %s\n", time.Since(started))
	if err := checkInitialPublicKey(initial); err != nil {
		return err
	}
	initState.PublicKey = initial.PublicKey
	initState.Hash = initial.Hash
	var encodedState bytes.Buffer
	if _, err := initState.WriteTo(&encodedState); err != nil {
		return err
	}
	challengeBytes, err := os.ReadFile(filepath.Join(dir, ceremonyChallengeName))
	if err != nil {
		return err
	}
	if !bytes.Equal(challengeBytes, encodedState.Bytes()) {
		return fmt.Errorf("%s is not the initial state of the pinned R1CS and ptau", ceremonyChallengeName)
	}
	var encodedEvaluations bytes.Buffer
	if _, err := evaluations.WriteTo(&encodedEvaluations); err != nil {
		return err
	}
	evaluationsBytes, err := os.ReadFile(filepath.Join(dir, CeremonyEvaluationsPath))
	if err != nil {
		return err
	}
	if !bytes.Equal(evaluationsBytes, encodedEvaluations.Bytes()) {
		return fmt.Errorf("%s is not derived from the pinned R1CS and ptau", CeremonyEvaluationsPath)
	}
	fmt.Printf("[ceremony] initial challenge and evaluations match the pinned inputs\n")
	return nil
}

// CeremonyExport verifies the transcript chain, binds it to the pinned ptau
// and R1CS by recomputing the initial state, and derives the keystore files
// from the final state, together with a sha256sums.json record.
func CeremonyExport(dir, ptauPath, r1csPath, keystoreOut string) error {
	if ptauPath == "" || r1csPath == "" {
		return fmt.Errorf("export requires the pinned ptau and r1cs to bind the transcript")
	}
	chain, err := verifyCeremonyChain(dir)
	if err != nil {
		return err
	}
	if len(chain.records) == 0 {
		return fmt.Errorf("refusing to export a transcript with zero contributions")
	}
	transcript, err := readCeremonyTranscript(dir)
	if err != nil {
		return err
	}
	if transcript.InitialHash != hex.EncodeToString(chain.initialState.Hash) {
		return fmt.Errorf("transcript initial hash does not match %s", ceremonyChallengeName)
	}
	if err := verifyCeremonyInputs(dir, transcript, ptauPath, r1csPath, chain.initialState); err != nil {
		return err
	}
	finalState := chain.finalState

	if err := checkEvaluationsBounds(filepath.Join(dir, CeremonyEvaluationsPath)); err != nil {
		return err
	}
	evaluationsFile, err := os.Open(filepath.Join(dir, CeremonyEvaluationsPath))
	if err != nil {
		return err
	}
	var evaluations mpcsetup.Phase2Evaluations
	_, err = evaluations.ReadFrom(evaluationsFile)
	closeErr := evaluationsFile.Close()
	if err != nil {
		return fmt.Errorf("decode %s: %w", CeremonyEvaluationsPath, err)
	}
	if closeErr != nil {
		return closeErr
	}

	// ExtractKeys reads only the alpha, beta, and betaG2 base points from the
	// Phase 1 transcript, so a two-element prefix is sufficient here.
	phase1, err := ReadPhase1(ptauPath, 1)
	if err != nil {
		return err
	}
	ccs, err := ReadCircuit(ecc.BN254, r1csPath)
	if err != nil {
		return err
	}
	r1cs, ok := ccs.(*csbn254.R1CS)
	if !ok {
		return fmt.Errorf("circuit file is not a BN254 R1CS")
	}
	extractStarted := time.Now()
	provingKey, verifyingKey := mpcsetup.ExtractKeys(phase1, finalState, &evaluations, r1cs.GetNbConstraints())
	fmt.Printf("[ceremony] keys extracted in %s\n", time.Since(extractStarted))

	if err := os.MkdirAll(keystoreOut, 0o755); err != nil {
		return err
	}
	if _, _, err := writeCeremonyFile(&provingKey, filepath.Join(keystoreOut, PK_PATH)); err != nil {
		return err
	}
	if _, _, err := writeCeremonyFile(&verifyingKey, filepath.Join(keystoreOut, VK_PATH)); err != nil {
		return err
	}
	r1csOutPath := filepath.Join(keystoreOut, CIRCUIT_PATH)
	if _, _, err := writeCeremonyFile(ccs, r1csOutPath); err != nil {
		return err
	}
	r1csOutSha256, _, err := sha256File(r1csOutPath)
	if err != nil {
		return err
	}
	r1csSha256, _, err := sha256File(r1csPath)
	if err != nil {
		return err
	}
	if r1csOutSha256 != r1csSha256 {
		return fmt.Errorf("r1cs re-encoding is not byte-stable: %s encodes differently from %s", r1csPath, r1csOutPath)
	}
	ptauSha256, _, err := sha256File(ptauPath)
	if err != nil {
		return err
	}
	sums := CeremonyKeystoreSums{
		Files:                 map[string]string{},
		CircuitSha256:         r1csSha256,
		PtauSha256:            ptauSha256,
		FinalContributionHash: hex.EncodeToString(finalState.Hash),
	}
	for _, name := range []string{PK_PATH, VK_PATH, CIRCUIT_PATH} {
		digest, _, err := sha256File(filepath.Join(keystoreOut, name))
		if err != nil {
			return err
		}
		sums.Files[name] = digest
	}
	sumsBytes, err := json.MarshalIndent(&sums, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(keystoreOut, "sha256sums.json"), sumsBytes, 0o644); err != nil {
		return err
	}
	fmt.Printf("[ceremony] keystore written to %s, final contribution hash=%s\n", keystoreOut, sums.FinalContributionHash)
	return nil
}

type ptauSectionInfo struct {
	id   uint32
	size uint64
}

// parsePtauSections decodes the ptau header and the interleaved section table.
func parsePtauSections(path string) (width, filePower, ceremonyPower uint32, modulusMatches bool, sections []ptauSectionInfo, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, 0, false, nil, err
	}
	defer f.Close()
	var magic [4]byte
	if _, err = io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != "ptau" {
		return 0, 0, 0, false, nil, fmt.Errorf("invalid ptau header")
	}
	var version, count uint32
	if binary.Read(f, binary.LittleEndian, &version) != nil || binary.Read(f, binary.LittleEndian, &count) != nil ||
		version != 1 || count == 0 || count > 64 {
		return 0, 0, 0, false, nil, fmt.Errorf("invalid ptau version or section count")
	}
	stat, err := f.Stat()
	if err != nil {
		return 0, 0, 0, false, nil, err
	}
	seenSections := map[uint32]bool{}
	sawHeader := false
	for i := uint32(0); i < count; i++ {
		var id uint32
		var size uint64
		if binary.Read(f, binary.LittleEndian, &id) != nil || binary.Read(f, binary.LittleEndian, &size) != nil {
			return 0, 0, 0, false, nil, fmt.Errorf("invalid section header")
		}
		pos, seekErr := f.Seek(0, io.SeekCurrent)
		if seekErr != nil || size > uint64(stat.Size()-pos) {
			return 0, 0, 0, false, nil, fmt.Errorf("truncated section %d", id)
		}
		if seenSections[id] {
			return 0, 0, 0, false, nil, fmt.Errorf("duplicate section %d", id)
		}
		seenSections[id] = true
		if id == 1 {
			if size != 44 {
				return 0, 0, 0, false, nil, fmt.Errorf("invalid ptau curve header")
			}
			var modulus [32]byte
			if binary.Read(f, binary.LittleEndian, &width) != nil {
				return 0, 0, 0, false, nil, fmt.Errorf("invalid field width")
			}
			if _, err = io.ReadFull(f, modulus[:]); err != nil {
				return 0, 0, 0, false, nil, err
			}
			if binary.Read(f, binary.LittleEndian, &filePower) != nil || binary.Read(f, binary.LittleEndian, &ceremonyPower) != nil {
				return 0, 0, 0, false, nil, fmt.Errorf("invalid power")
			}
			for i := 0; i < 16; i++ {
				modulus[i], modulus[31-i] = modulus[31-i], modulus[i]
			}
			modulusMatches = new(big.Int).SetBytes(modulus[:]).Cmp(fp.Modulus()) == 0
			sawHeader = true
		} else {
			if _, err = f.Seek(int64(size), io.SeekCurrent); err != nil {
				return 0, 0, 0, false, nil, err
			}
		}
		sections = append(sections, ptauSectionInfo{id: id, size: size})
	}
	if !sawHeader {
		return 0, 0, 0, false, nil, fmt.Errorf("missing ptau curve header section 1")
	}
	return width, filePower, ceremonyPower, modulusMatches, sections, nil
}

func ptauFilePower(path string) (uint32, error) {
	width, filePower, _, _, _, err := parsePtauSections(path)
	if err != nil {
		return 0, fmt.Errorf("parse ptau header: %w", err)
	}
	if width != 32 {
		return 0, fmt.Errorf("ptau field width %d is not 32", width)
	}
	return filePower, nil
}

// CeremonyInspectPtau reports a ptau file's structure, digest, and the
// algebraic consistency of the consumed parameter prefix. The Phase 1
// contribution transcript itself lives in section 7 and is verified by the
// Perpetual Powers of Tau tooling; this inspection pins the file digest.
// domainPower selects the consumed prefix to verify: 0 verifies the whole
// file, a circuit's domain power verifies exactly what setup consumes.
func CeremonyInspectPtau(ptauPath, expectedSha256 string, domainPower uint) error {
	width, filePower, ceremonyPower, modulusMatches, sections, err := parsePtauSections(ptauPath)
	if err != nil {
		return err
	}
	fmt.Printf("[ceremony] ptau width=%d file_power=%d ceremony_power=%d bn254_modulus=%t sections=%d\n",
		width, filePower, ceremonyPower, modulusMatches, len(sections))
	if width != 32 || !modulusMatches {
		return fmt.Errorf("ptau curve is not BN254")
	}
	for _, section := range sections {
		fmt.Printf("[ceremony] section %d size %d\n", section.id, section.size)
	}
	started := time.Now()
	digest, size, err := sha256File(ptauPath)
	if err != nil {
		return err
	}
	fmt.Printf("[ceremony] sha256=%s size=%d hashed in %s\n", digest, size, time.Since(started))
	if expectedSha256 != "" {
		if !strings.EqualFold(digest, expectedSha256) {
			return fmt.Errorf("ptau sha256 %s does not match expected %s", digest, expectedSha256)
		}
		fmt.Printf("[ceremony] sha256 matches the pinned digest\n")
	}
	inspectPower := domainPower
	if inspectPower == 0 {
		inspectPower = uint(filePower)
	}
	if inspectPower > uint(filePower) {
		return fmt.Errorf("domain power %d exceeds the ptau file power %d", inspectPower, filePower)
	}
	phase1, err := ReadPhase1(ptauPath, inspectPower)
	if err != nil {
		return err
	}
	if err := checkPtauPoints(phase1); err != nil {
		return err
	}
	if err := checkPtauPairings(phase1); err != nil {
		return err
	}
	fmt.Printf("[ceremony] prefix verified through domain power %d: %d tau_g1, %d alpha_tau_g1, %d beta_tau_g1, %d tau_g2 points\n",
		inspectPower, len(phase1.Parameters.G1.Tau), len(phase1.Parameters.G1.AlphaTau), len(phase1.Parameters.G1.BetaTau), len(phase1.Parameters.G2.Tau))
	return nil
}

// runPointChecks runs check over all indices on the available cores and
// returns the first failure.
func runPointChecks(count int, check func(index int) error) error {
	workers := runtime.GOMAXPROCS(0)
	if workers > count {
		workers = count
	}
	var firstErr error
	var mutex sync.Mutex
	var nextIndex atomic.Int64
	var waitGroup sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for {
				index := int(nextIndex.Add(1)) - 1
				if index >= count {
					return
				}
				if err := check(index); err != nil {
					mutex.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mutex.Unlock()
					return
				}
			}
		}()
	}
	waitGroup.Wait()
	return firstErr
}

func checkPtauPoints(phase1 *mpcsetup.Phase1) error {
	groups := []struct {
		name   string
		points []curve.G1Affine
	}{
		{"tau_g1", phase1.Parameters.G1.Tau},
		{"alpha_tau_g1", phase1.Parameters.G1.AlphaTau},
		{"beta_tau_g1", phase1.Parameters.G1.BetaTau},
	}
	for _, group := range groups {
		points := group.points
		err := runPointChecks(len(points), func(i int) error {
			if points[i].IsInfinity() {
				return fmt.Errorf("%s point %d is the neutral element", group.name, i)
			}
			if !points[i].IsOnCurve() {
				return fmt.Errorf("%s point %d is not on the curve", group.name, i)
			}
			if !points[i].IsInSubGroup() {
				return fmt.Errorf("%s point %d is not in the subgroup", group.name, i)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	tau2 := phase1.Parameters.G2.Tau
	if err := runPointChecks(len(tau2), func(i int) error {
		if tau2[i].IsInfinity() {
			return fmt.Errorf("tau_g2 point %d is the neutral element", i)
		}
		if !tau2[i].IsOnCurve() {
			return fmt.Errorf("tau_g2 point %d is not on the curve", i)
		}
		if !tau2[i].IsInSubGroup() {
			return fmt.Errorf("tau_g2 point %d is not in the subgroup", i)
		}
		return nil
	}); err != nil {
		return err
	}
	if phase1.Parameters.G2.Beta.IsInfinity() {
		return fmt.Errorf("beta_g2 is the neutral element")
	}
	if !phase1.Parameters.G2.Beta.IsOnCurve() || !phase1.Parameters.G2.Beta.IsInSubGroup() {
		return fmt.Errorf("beta_g2 is not a valid subgroup point")
	}
	return nil
}

// linearCombinationSuccessors returns L1 = Σ rᵢ·Aᵢ and L2 = Σ rᵢ·Aᵢ₊₁ over
// random scalars, the batched form of the successor relation between adjacent
// powers (Schwartz-Zippel: one pairing check replaces len(A)-1).
func linearCombinationSuccessors(points []curve.G1Affine) (curve.G1Affine, curve.G1Affine, error) {
	if len(points) < 2 {
		return curve.G1Affine{}, curve.G1Affine{}, fmt.Errorf("successor chain needs at least two points, got %d", len(points))
	}
	scalars := make([]fr.Element, len(points)-1)
	for i := range scalars {
		scalars[i].SetRandom()
	}
	tasks := runtime.GOMAXPROCS(0) / 2
	if tasks < 1 {
		tasks = 1
	}
	var left, right curve.G1Affine
	leftResult, err := left.MultiExp(points[:len(points)-1], scalars, ecc.MultiExpConfig{NbTasks: tasks})
	if err != nil {
		return curve.G1Affine{}, curve.G1Affine{}, err
	}
	rightResult, err := right.MultiExp(points[1:], scalars, ecc.MultiExpConfig{NbTasks: tasks})
	if err != nil {
		return curve.G1Affine{}, curve.G1Affine{}, err
	}
	return *leftResult, *rightResult, nil
}

func linearCombinationSuccessorsG2(points []curve.G2Affine) (curve.G2Affine, curve.G2Affine, error) {
	if len(points) < 2 {
		return curve.G2Affine{}, curve.G2Affine{}, fmt.Errorf("successor chain needs at least two points, got %d", len(points))
	}
	scalars := make([]fr.Element, len(points)-1)
	for i := range scalars {
		scalars[i].SetRandom()
	}
	tasks := runtime.GOMAXPROCS(0) / 2
	if tasks < 1 {
		tasks = 1
	}
	var left, right curve.G2Affine
	leftResult, err := left.MultiExp(points[:len(points)-1], scalars, ecc.MultiExpConfig{NbTasks: tasks})
	if err != nil {
		return curve.G2Affine{}, curve.G2Affine{}, err
	}
	rightResult, err := right.MultiExp(points[1:], scalars, ecc.MultiExpConfig{NbTasks: tasks})
	if err != nil {
		return curve.G2Affine{}, curve.G2Affine{}, err
	}
	return *leftResult, *rightResult, nil
}

func checkPtauPairings(phase1 *mpcsetup.Phase1) error {
	_, _, g1, g2 := curve.Generators()
	tau1 := phase1.Parameters.G1.Tau
	tau2 := phase1.Parameters.G2.Tau
	if !tau1[0].Equal(&g1) {
		return fmt.Errorf("tau_g1[0] is not the standard generator")
	}
	if !tau2[0].Equal(&g2) {
		return fmt.Errorf("tau_g2[0] is not the standard generator")
	}
	if !sameCurveRatio(&tau1[1], &g1, &g2, &tau2[1]) {
		return fmt.Errorf("tau powers in G1 and G2 do not commit to the same tau")
	}
	tauLeft, tauRight, err := linearCombinationSuccessors(tau1)
	if err != nil {
		return err
	}
	if !sameCurveRatio(&tauLeft, &tauRight, &tau2[1], &g2) {
		return fmt.Errorf("tau powers in G1 are not a successor chain")
	}
	alphaLeft, alphaRight, err := linearCombinationSuccessors(phase1.Parameters.G1.AlphaTau)
	if err != nil {
		return err
	}
	if !sameCurveRatio(&alphaLeft, &alphaRight, &tau2[1], &g2) {
		return fmt.Errorf("alpha tau powers are not a successor chain")
	}
	betaLeft, betaRight, err := linearCombinationSuccessors(phase1.Parameters.G1.BetaTau)
	if err != nil {
		return err
	}
	if !sameCurveRatio(&betaLeft, &betaRight, &tau2[1], &g2) {
		return fmt.Errorf("beta tau powers are not a successor chain")
	}
	tau2Left, tau2Right, err := linearCombinationSuccessorsG2(tau2)
	if err != nil {
		return err
	}
	if !sameCurveRatio(&tau1[1], &g1, &tau2Left, &tau2Right) {
		return fmt.Errorf("tau powers in G2 are not a successor chain")
	}
	if !sameCurveRatio(&phase1.Parameters.G1.BetaTau[0], &g1, &g2, &phase1.Parameters.G2.Beta) {
		return fmt.Errorf("beta in G1 and G2 do not commit to the same beta")
	}
	return nil
}

// sameCurveRatio checks e(a1, a2) == e(b1, b2) over already validated points.
func sameCurveRatio(a1, b1 *curve.G1Affine, a2, b2 *curve.G2Affine) bool {
	var negA2 curve.G2Affine
	negA2.Neg(a2)
	res, err := curve.PairingCheck([]curve.G1Affine{*a1, *b1}, []curve.G2Affine{negA2, *b2})
	if err != nil {
		return false
	}
	return res
}
