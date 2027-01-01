package verifier_test

import (
	"fmt"
	"math/big"
	"math/bits"
	"sync"
	"testing"

	"github.com/cf/gnark-plonky2-verifier/challenger"
	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/plonk/gates"
	"github.com/cf/gnark-plonky2-verifier/poseidon"
	"github.com/cf/gnark-plonky2-verifier/types"
	"github.com/cf/gnark-plonky2-verifier/variables"
	"github.com/cf/gnark-plonky2-verifier/verifier"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/field/goldilocks"
	"github.com/consensys/gnark/constraint/solver"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

// captureHint records evaluated wire values during out-of-circuit fixture generation.
var (
	captureMu     sync.Mutex
	captureValues []*big.Int
)

func init() {
	solver.RegisterHint(captureHint)
}

func captureHint(_ *big.Int, inputs []*big.Int, results []*big.Int) error {
	captureMu.Lock()
	defer captureMu.Unlock()
	for i, in := range inputs {
		captureValues = append(captureValues, new(big.Int).Set(in))
		results[i] = new(big.Int).Set(in)
	}
	return nil
}

func runCaptureCircuit(t *testing.T, curve ecc.ID, template, assignment frontend.Circuit) []*big.Int {
	t.Helper()
	field := curve.ScalarField()
	cs, err := frontend.Compile(field, r1cs.NewBuilder, template)
	if err != nil {
		t.Fatalf("compile helper circuit: %v", err)
	}
	w, err := frontend.NewWitness(assignment, field)
	if err != nil {
		t.Fatalf("witness helper circuit: %v", err)
	}
	captureMu.Lock()
	captureValues = nil
	captureMu.Unlock()
	if err := cs.IsSolved(w); err != nil {
		t.Fatalf("solve helper circuit: %v", err)
	}
	captureMu.Lock()
	defer captureMu.Unlock()
	out := make([]*big.Int, len(captureValues))
	copy(out, captureValues)
	return out
}

func emitCapture(api frontend.API, vars ...frontend.Variable) {
	if len(vars) == 0 {
		return
	}
	if _, err := api.Compiler().NewHint(captureHint, len(vars), vars...); err != nil {
		panic(err)
	}
}

type glHashHelperCircuit struct {
	Inputs []frontend.Variable
}

func (c *glHashHelperCircuit) Define(api frontend.API) error {
	chip := poseidon.NewGoldilocksChip(api)
	vars := make([]gl.Variable, len(c.Inputs))
	for i, v := range c.Inputs {
		vars[i] = gl.NewVariable(v)
	}
	out := chip.HashNToMNoPad(vars, poseidon.POSEIDON_GL_HASH_SIZE)
	emitCapture(api, out[0].Limb, out[1].Limb, out[2].Limb, out[3].Limb)
	return nil
}

type merkleHelperCircuit struct {
	Leaves    [][]frontend.Variable
	CapHeight int `gnark:"-"`
}

func (c *merkleHelperCircuit) Define(api frontend.API) error {
	outer := poseidon.NewOuterHash(api)
	n := len(c.Leaves)
	level := make([]frontend.Variable, n)
	for i, leaf := range c.Leaves {
		vars := make([]gl.Variable, len(leaf))
		for j, v := range leaf {
			vars[j] = gl.NewVariable(v)
		}
		level[i] = outer.HashOrNoop(vars)
	}
	emitCapture(api, level...)
	capSize := 1 << c.CapHeight
	for len(level) > capSize {
		next := make([]frontend.Variable, len(level)/2)
		for i := range next {
			next[i] = outer.Poseidon(poseidon.NativeState{0, 0, level[2*i], level[2*i+1]})[0]
		}
		emitCapture(api, next...)
		level = next
	}
	return nil
}

type merkleTree struct {
	levels [][]*big.Int
}

func buildMerkleTree(t *testing.T, curve ecc.ID, leaves [][]uint64, capHeight int) merkleTree {
	t.Helper()
	fLeaves := make([][]frontend.Variable, len(leaves))
	for i, leaf := range leaves {
		fLeaves[i] = make([]frontend.Variable, len(leaf))
		for j, v := range leaf {
			fLeaves[i][j] = v
		}
	}
	tplLeaves := make([][]frontend.Variable, len(leaves))
	for i, leaf := range leaves {
		tplLeaves[i] = make([]frontend.Variable, len(leaf))
	}
	captured := runCaptureCircuit(t, curve,
		&merkleHelperCircuit{Leaves: tplLeaves, CapHeight: capHeight},
		&merkleHelperCircuit{Leaves: fLeaves, CapHeight: capHeight},
	)
	var levels [][]*big.Int
	offset := 0
	size := len(leaves)
	capSize := 1 << capHeight
	for {
		levels = append(levels, captured[offset:offset+size])
		offset += size
		if size <= capSize {
			break
		}
		size /= 2
	}
	return merkleTree{levels: levels}
}

func (m merkleTree) cap() []*big.Int {
	return m.levels[len(m.levels)-1]
}

func (m merkleTree) siblings(index int) []*big.Int {
	depth := len(m.levels) - 1
	sibs := make([]*big.Int, depth)
	idx := index
	for d := 0; d < depth; d++ {
		sibs[d] = new(big.Int).Set(m.levels[d][idx^1])
		idx >>= 1
	}
	return sibs
}

type transcriptStage1Circuit struct {
	Common        types.CommonCircuitData `gnark:"-"`
	CircuitDigest frontend.Variable
	PubHash       [4]frontend.Variable
	WiresCap      []frontend.Variable
	ZsCap         []frontend.Variable
	QuotCap       []frontend.Variable
}

func (c *transcriptStage1Circuit) Define(api frontend.API) error {
	ch := challenger.NewChipForTranscript(api, c.Common.TranscriptVersion)
	observeFriParams(ch, c.Common)
	ch.ObserveNativeHash(c.CircuitDigest)
	var ph poseidon.GoldilocksHashOut
	for i := range ph {
		ph[i] = gl.NewVariable(c.PubHash[i])
	}
	ch.ObserveHash(ph)
	ch.ObserveCap(c.WiresCap)
	_ = ch.GetNChallenges(c.Common.Config.NumChallenges)
	_ = ch.GetNChallenges(c.Common.Config.NumChallenges)
	ch.ObserveCap(c.ZsCap)
	_ = ch.GetNChallenges(c.Common.Config.NumChallenges)
	ch.ObserveCap(c.QuotCap)
	zeta := ch.GetExtensionChallenge()
	emitCapture(api, zeta[0].Limb, zeta[1].Limb)
	return nil
}

type transcriptStage2Circuit struct {
	Common   types.CommonCircuitData `gnark:"-"`
	Proof    variables.Proof
	PubHash  [4]frontend.Variable
	VkDigest frontend.Variable
}

func (c *transcriptStage2Circuit) Define(api frontend.API) error {
	vc := verifier.NewVerifierChip(api, c.Common)
	var ph poseidon.GoldilocksHashOut
	for i := range ph {
		ph[i] = gl.NewVariable(c.PubHash[i])
	}
	vk := variables.VerifierOnlyCircuitData{CircuitDigest: c.VkDigest}
	challenges := vc.GetChallenges(c.Proof, ph, vk)
	out := []frontend.Variable{
		challenges.FriChallenges.FriAlpha[0].Limb,
		challenges.FriChallenges.FriAlpha[1].Limb,
		challenges.FriChallenges.FriPowResponse.Limb,
	}
	for _, q := range challenges.FriChallenges.FriQueryIndices {
		out = append(out, q.Limb)
	}
	emitCapture(api, out...)
	return nil
}

func observeFriParams(ch *challenger.Chip, common types.CommonCircuitData) {
	friConfig := common.FriParams.Config
	ch.ObserveElement(gl.NewVariable(friConfig.RateBits))
	ch.ObserveElement(gl.NewVariable(friConfig.CapHeight))
	ch.ObserveElement(gl.NewVariable(friConfig.ProofOfWorkBits))
	ch.ObserveElement(gl.NewVariable(friConfig.ReductionStrategy.Variant))
	switch friConfig.ReductionStrategy.Variant {
	case 0:
		for _, arityBit := range friConfig.ReductionStrategy.FixedArityBits {
			ch.ObserveElement(gl.NewVariable(arityBit))
		}
	case 1:
		ch.ObserveElement(gl.NewVariable(friConfig.ReductionStrategy.ArityBits))
		ch.ObserveElement(gl.NewVariable(friConfig.ReductionStrategy.FinalPolyBits))
	default:
		ch.ObserveElement(gl.NewVariable(friConfig.ReductionStrategy.MaxArityBits))
	}
	ch.ObserveElement(gl.NewVariable(friConfig.NumQueryRounds))
	hidingVal := uint64(0)
	if common.FriParams.Hiding {
		hidingVal = 1
	}
	ch.ObserveElement(gl.NewVariable(hidingVal))
	ch.ObserveElement(gl.NewVariable(common.FriParams.DegreeBits))
	for _, arityBit := range common.FriParams.ReductionArityBits {
		ch.ObserveElement(gl.NewVariable(arityBit))
	}
}

type qeVal [2]goldilocks.Element

func qeFromUint64(a, b uint64) qeVal {
	return qeVal{goldilocks.NewElement(a), goldilocks.NewElement(b)}
}

func qeAdd(a, b qeVal) qeVal {
	var r qeVal
	r[0].Add(&a[0], &b[0])
	r[1].Add(&a[1], &b[1])
	return r
}

func qeMul(a, b qeVal) qeVal {
	var r qeVal
	var t0, t1, t2, t3, w goldilocks.Element
	w.SetUint64(gl.W)
	t0.Mul(&a[0], &b[0])
	t1.Mul(&a[1], &b[1])
	t1.Mul(&t1, &w)
	r[0].Add(&t0, &t1)
	t2.Mul(&a[0], &b[1])
	t3.Mul(&a[1], &b[0])
	r[1].Add(&t2, &t3)
	return r
}

func qeScale(a qeVal, s uint64) qeVal {
	var r qeVal
	se := goldilocks.NewElement(s)
	r[0].Mul(&a[0], &se)
	r[1].Mul(&a[1], &se)
	return r
}

type syntheticFixture struct {
	common       types.CommonCircuitData
	proof        variables.Proof
	vk           variables.VerifierOnlyCircuitData
	publicInputs []gl.Variable
}

func cloneProof(p variables.Proof) variables.Proof {
	cloneCap := func(c variables.FriMerkleCap) variables.FriMerkleCap {
		out := make(variables.FriMerkleCap, len(c))
		copy(out, c)
		return out
	}
	cloneQEs := func(s []gl.QuadraticExtensionVariable) []gl.QuadraticExtensionVariable {
		out := make([]gl.QuadraticExtensionVariable, len(s))
		copy(out, s)
		return out
	}
	cloneVars := func(s []gl.Variable) []gl.Variable {
		out := make([]gl.Variable, len(s))
		copy(out, s)
		return out
	}
	out := variables.Proof{
		WiresCap:                  cloneCap(p.WiresCap),
		PlonkZsPartialProductsCap: cloneCap(p.PlonkZsPartialProductsCap),
		QuotientPolysCap:          cloneCap(p.QuotientPolysCap),
		Openings: variables.OpeningSet{
			Constants:       cloneQEs(p.Openings.Constants),
			PlonkSigmas:     cloneQEs(p.Openings.PlonkSigmas),
			Wires:           cloneQEs(p.Openings.Wires),
			PlonkZs:         cloneQEs(p.Openings.PlonkZs),
			PlonkZsNext:     cloneQEs(p.Openings.PlonkZsNext),
			PartialProducts: cloneQEs(p.Openings.PartialProducts),
			QuotientPolys:   cloneQEs(p.Openings.QuotientPolys),
		},
		OpeningProof: variables.FriProof{
			CommitPhaseMerkleCaps: make([]variables.FriMerkleCap, len(p.OpeningProof.CommitPhaseMerkleCaps)),
			QueryRoundProofs:      make([]variables.FriQueryRound, len(p.OpeningProof.QueryRoundProofs)),
			FinalPoly:             variables.PolynomialCoeffs{Coeffs: cloneQEs(p.OpeningProof.FinalPoly.Coeffs)},
			PowWitness:            p.OpeningProof.PowWitness,
		},
	}
	for i, c := range p.OpeningProof.CommitPhaseMerkleCaps {
		out.OpeningProof.CommitPhaseMerkleCaps[i] = cloneCap(c)
	}
	for i, qr := range p.OpeningProof.QueryRoundProofs {
		eps := make([]variables.FriEvalProof, len(qr.InitialTreesProof.EvalsProofs))
		for j, ep := range qr.InitialTreesProof.EvalsProofs {
			sibs := make([]frontend.Variable, len(ep.MerkleProof.Siblings))
			copy(sibs, ep.MerkleProof.Siblings)
			eps[j] = variables.FriEvalProof{
				Elements:    cloneVars(ep.Elements),
				MerkleProof: variables.FriMerkleProof{Siblings: sibs},
			}
		}
		steps := make([]variables.FriQueryStep, len(qr.Steps))
		for j, st := range qr.Steps {
			sibs := make([]frontend.Variable, len(st.MerkleProof.Siblings))
			copy(sibs, st.MerkleProof.Siblings)
			steps[j] = variables.FriQueryStep{
				Evals:       cloneQEs(st.Evals),
				MerkleProof: variables.FriMerkleProof{Siblings: sibs},
			}
		}
		out.OpeningProof.QueryRoundProofs[i] = variables.FriQueryRound{
			InitialTreesProof: variables.FriInitialTreeProof{EvalsProofs: eps},
			Steps:             steps,
		}
	}
	return out
}

func cloneVK(vk variables.VerifierOnlyCircuitData) variables.VerifierOnlyCircuitData {
	capCopy := make(variables.FriMerkleCap, len(vk.ConstantSigmasCap))
	copy(capCopy, vk.ConstantSigmasCap)
	return variables.VerifierOnlyCircuitData{
		ConstantSigmasCap: capCopy,
		CircuitDigest:     vk.CircuitDigest,
	}
}

func cloneInputs(in []gl.Variable) []gl.Variable {
	out := make([]gl.Variable, len(in))
	copy(out, in)
	return out
}

func toFriCap(vals []*big.Int) variables.FriMerkleCap {
	out := make(variables.FriMerkleCap, len(vals))
	for i, v := range vals {
		out[i] = new(big.Int).Set(v)
	}
	return out
}

func toSiblings(vals []*big.Int) variables.FriMerkleProof {
	out := make([]frontend.Variable, len(vals))
	for i, v := range vals {
		out[i] = new(big.Int).Set(v)
	}
	return variables.FriMerkleProof{Siblings: out}
}

func toGLVars(vals []uint64) []gl.Variable {
	out := make([]gl.Variable, len(vals))
	for i, v := range vals {
		out[i] = gl.NewVariable(v)
	}
	return out
}

func qeToVar(q qeVal) gl.QuadraticExtensionVariable {
	return gl.NewQuadraticExtensionVariable(gl.NewVariable(q[0].Uint64()), gl.NewVariable(q[1].Uint64()))
}

// buildSyntheticFixture constructs a mathematically valid Plonky2 proof for a minimal
// PublicInputGate circuit (all polynomials have degree <= 1, so FRI quotients are exact constants).
func buildSyntheticFixture(t *testing.T, curve ecc.ID, transcriptVersion string, pubInputs []uint64) syntheticFixture {
	t.Helper()
	kis := []uint64{1, 7, 49, 343}
	friCfg := types.FriConfig{
		RateBits:        1,
		CapHeight:       1,
		ProofOfWorkBits: 2,
		ReductionStrategy: types.FriReductionStrategy{
			Variant:       1,
			ArityBits:     1,
			FinalPolyBits: 2,
		},
		NumQueryRounds: 2,
	}
	common := types.CommonCircuitData{
		TranscriptVersion: transcriptVersion,
		Config: types.CircuitConfig{
			NumWires:                4,
			NumRoutedWires:          4,
			NumConstants:            1,
			UseBaseArithmeticGate:   true,
			SecurityBits:            100,
			NumChallenges:           1,
			ZeroKnowledge:           false,
			MaxQuotientDegreeFactor: 2,
			FriConfig:               friCfg,
		},
		FriParams: types.FriParams{
			Config:             friCfg,
			Hiding:             false,
			DegreeBits:         3,
			ReductionArityBits: []uint64{1},
		},
		GateIds:              []string{"PublicInputGate"},
		SelectorsInfo:        *gates.NewSelectorsInfo([]uint64{0}, []uint64{0}, []uint64{1}),
		QuotientDegreeFactor: 2,
		NumGateConstraints:   4,
		NumConstants:         1,
		NumPublicInputs:      uint64(len(pubInputs)),
		KIs:                  kis,
		NumPartialProducts:   1,
		DegreeBits:           3,
	}

	// 1. Compute publicInputsHash = PoseidonGL(pubInputs).
	fPub := make([]frontend.Variable, len(pubInputs))
	for i, v := range pubInputs {
		fPub[i] = v
	}
	pubHashBig := runCaptureCircuit(t, curve,
		&glHashHelperCircuit{Inputs: make([]frontend.Variable, len(pubInputs))},
		&glHashHelperCircuit{Inputs: fPub},
	)
	var pubHash [4]uint64
	var pubHashVars [4]frontend.Variable
	for i := 0; i < 4; i++ {
		pubHash[i] = pubHashBig[i].Uint64()
		pubHashVars[i] = pubHash[i]
	}

	// 2. Build the 4 initial oracle Merkle trees on the LDE domain (size 2^(3+1) = 16).
	nLog := common.FriParams.DegreeBits + common.FriParams.Config.RateBits
	ldeSize := 1 << nLog
	omega := gl.PrimitiveRootOfUnity(nLog)
	cosetGen := gl.MULTIPLICATIVE_GROUP_GENERATOR

	oracle0Leaves := make([][]uint64, ldeSize)
	oracle1Leaves := make([][]uint64, ldeSize)
	oracle2Leaves := make([][]uint64, ldeSize)
	oracle3Leaves := make([][]uint64, ldeSize)

	for i := 0; i < ldeSize; i++ {
		rev := bits.Reverse64(uint64(i)) >> (64 - nLog)
		var pow, x goldilocks.Element
		pow.Exp(omega, new(big.Int).SetUint64(rev))
		x.Mul(&cosetGen, &pow)

		row0 := make([]uint64, 5)
		row0[0] = 0
		for j, k := range kis {
			var ke, prod goldilocks.Element
			ke.SetUint64(k)
			prod.Mul(&ke, &x)
			row0[1+j] = prod.Uint64()
		}
		oracle0Leaves[i] = row0
		oracle1Leaves[i] = []uint64{pubHash[0], pubHash[1], pubHash[2], pubHash[3]}
		oracle2Leaves[i] = []uint64{1, 1}
		oracle3Leaves[i] = []uint64{0, 0}
	}

	tree0 := buildMerkleTree(t, curve, oracle0Leaves, int(friCfg.CapHeight))
	tree1 := buildMerkleTree(t, curve, oracle1Leaves, int(friCfg.CapHeight))
	tree2 := buildMerkleTree(t, curve, oracle2Leaves, int(friCfg.CapHeight))
	tree3 := buildMerkleTree(t, curve, oracle3Leaves, int(friCfg.CapHeight))

	circuitDigest := big.NewInt(0x123456789abcdef)

	// 3. Run challenger stage 1 to derive PlonkZeta.
	stage1Out := runCaptureCircuit(t, curve,
		&transcriptStage1Circuit{
			Common:   common,
			WiresCap: make([]frontend.Variable, len(tree1.cap())),
			ZsCap:    make([]frontend.Variable, len(tree2.cap())),
			QuotCap:  make([]frontend.Variable, len(tree3.cap())),
		},
		&transcriptStage1Circuit{
			Common:        common,
			CircuitDigest: circuitDigest,
			PubHash:       pubHashVars,
			WiresCap:      toFriCap(tree1.cap()),
			ZsCap:         toFriCap(tree2.cap()),
			QuotCap:       toFriCap(tree3.cap()),
		},
	)
	zeta := qeFromUint64(stage1Out[0].Uint64(), stage1Out[1].Uint64())

	// 4. Evaluate exact polynomial openings at zeta and g*zeta.
	sigmas := make([]gl.QuadraticExtensionVariable, len(kis))
	for j, k := range kis {
		sigmas[j] = qeToVar(qeScale(zeta, k))
	}
	wires := make([]gl.QuadraticExtensionVariable, 4)
	for j := 0; j < 4; j++ {
		wires[j] = gl.NewQuadraticExtensionVariable(gl.NewVariable(pubHash[j]), gl.Zero())
	}
	openings := variables.OpeningSet{
		Constants:       []gl.QuadraticExtensionVariable{gl.ZeroExtension()},
		PlonkSigmas:     sigmas,
		Wires:           wires,
		PlonkZs:         []gl.QuadraticExtensionVariable{gl.OneExtension()},
		PlonkZsNext:     []gl.QuadraticExtensionVariable{gl.OneExtension()},
		PartialProducts: []gl.QuadraticExtensionVariable{gl.OneExtension()},
		QuotientPolys:   []gl.QuadraticExtensionVariable{gl.ZeroExtension(), gl.ZeroExtension()},
	}

	// 5. Derive FriAlpha using placeholder commit cap / final poly (FriAlpha is squeezed before them).
	placeholderCap := toFriCap([]*big.Int{big.NewInt(0), big.NewInt(0)})
	placeholderFinal := variables.PolynomialCoeffs{
		Coeffs: []gl.QuadraticExtensionVariable{gl.ZeroExtension(), gl.ZeroExtension(), gl.ZeroExtension(), gl.ZeroExtension()},
	}
	probeProof := variables.Proof{
		WiresCap:                  toFriCap(tree1.cap()),
		PlonkZsPartialProductsCap: toFriCap(tree2.cap()),
		QuotientPolysCap:          toFriCap(tree3.cap()),
		Openings:                  openings,
		OpeningProof: variables.FriProof{
			CommitPhaseMerkleCaps: []variables.FriMerkleCap{placeholderCap},
			FinalPoly:             placeholderFinal,
			PowWitness:            gl.Zero(),
		},
	}
	alphaOut := runCaptureCircuit(t, curve,
		&transcriptStage2Circuit{Common: common, Proof: cloneProof(probeProof)},
		&transcriptStage2Circuit{Common: common, Proof: cloneProof(probeProof), PubHash: pubHashVars, VkDigest: circuitDigest},
	)
	friAlpha := qeFromUint64(alphaOut[0].Uint64(), alphaOut[1].Uint64())

	// 6. Compute the exact constant FRI combined evaluation:
	// Batch 0: sum_{j=0..3} k_j * alpha^(1+j); Batch 1 multiplies by alpha^1 and adds 0.
	cVal := qeFromUint64(0, 0)
	alphaPow := friAlpha
	for _, k := range kis {
		cVal = qeAdd(cVal, qeScale(alphaPow, k))
		alphaPow = qeMul(alphaPow, friAlpha)
	}
	friConst := qeMul(friAlpha, cVal)

	// 7. Build FRI commit-phase layer 0 Merkle tree (8 coset leaves, each [friConst, friConst]).
	commitLeaves := make([][]uint64, ldeSize/2)
	for i := range commitLeaves {
		commitLeaves[i] = []uint64{
			friConst[0].Uint64(), friConst[1].Uint64(),
			friConst[0].Uint64(), friConst[1].Uint64(),
		}
	}
	commitTree := buildMerkleTree(t, curve, commitLeaves, int(friCfg.CapHeight))
	finalPoly := variables.PolynomialCoeffs{
		Coeffs: []gl.QuadraticExtensionVariable{
			qeToVar(friConst),
			gl.ZeroExtension(),
			gl.ZeroExtension(),
			gl.ZeroExtension(),
		},
	}

	// 8. Find a valid PowWitness satisfying ProofOfWorkBits leading zeros, and capture query indices.
	// Compile the transcript helper circuit once and reuse it across PoW candidates.
	maxPow := uint64(1) << (64 - friCfg.ProofOfWorkBits)
	probeProof.OpeningProof.CommitPhaseMerkleCaps = []variables.FriMerkleCap{toFriCap(commitTree.cap())}
	probeProof.OpeningProof.FinalPoly = finalPoly
	stage2CS, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &transcriptStage2Circuit{
		Common: common,
		Proof:  cloneProof(probeProof),
	})
	if err != nil {
		t.Fatalf("compile stage2 helper: %v", err)
	}
	var powWitness uint64
	var queryIndices []uint64
	found := false
	for w := uint64(0); w < 256; w++ {
		probeProof.OpeningProof.PowWitness = gl.NewVariable(w)
		witness, err := frontend.NewWitness(&transcriptStage2Circuit{
			Common:   common,
			Proof:    cloneProof(probeProof),
			PubHash:  pubHashVars,
			VkDigest: circuitDigest,
		}, curve.ScalarField())
		if err != nil {
			t.Fatalf("witness stage2 helper: %v", err)
		}
		captureMu.Lock()
		captureValues = nil
		captureMu.Unlock()
		if err := stage2CS.IsSolved(witness); err != nil {
			t.Fatalf("solve stage2 helper: %v", err)
		}
		captureMu.Lock()
		out := make([]*big.Int, len(captureValues))
		copy(out, captureValues)
		captureMu.Unlock()
		if out[2].Uint64() < maxPow {
			powWitness = w
			queryIndices = []uint64{out[3].Uint64(), out[4].Uint64()}
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("failed to find PowWitness within 256 tries")
	}

	// 9. Assemble FRI query round proofs for each queried index.
	queryRounds := make([]variables.FriQueryRound, len(queryIndices))
	mask := uint64(ldeSize - 1)
	for r, qIdx := range queryIndices {
		xIdx := int(qIdx & mask)
		cosetIdx := xIdx >> 1
		queryRounds[r] = variables.FriQueryRound{
			InitialTreesProof: variables.FriInitialTreeProof{
				EvalsProofs: []variables.FriEvalProof{
					{Elements: toGLVars(oracle0Leaves[xIdx]), MerkleProof: toSiblings(tree0.siblings(xIdx))},
					{Elements: toGLVars(oracle1Leaves[xIdx]), MerkleProof: toSiblings(tree1.siblings(xIdx))},
					{Elements: toGLVars(oracle2Leaves[xIdx]), MerkleProof: toSiblings(tree2.siblings(xIdx))},
					{Elements: toGLVars(oracle3Leaves[xIdx]), MerkleProof: toSiblings(tree3.siblings(xIdx))},
				},
			},
			Steps: []variables.FriQueryStep{
				{
					Evals:       []gl.QuadraticExtensionVariable{qeToVar(friConst), qeToVar(friConst)},
					MerkleProof: toSiblings(commitTree.siblings(cosetIdx)),
				},
			},
		}
	}

	proof := variables.Proof{
		WiresCap:                  toFriCap(tree1.cap()),
		PlonkZsPartialProductsCap: toFriCap(tree2.cap()),
		QuotientPolysCap:          toFriCap(tree3.cap()),
		Openings:                  openings,
		OpeningProof: variables.FriProof{
			CommitPhaseMerkleCaps: []variables.FriMerkleCap{toFriCap(commitTree.cap())},
			QueryRoundProofs:      queryRounds,
			FinalPoly:             finalPoly,
			PowWitness:            gl.NewVariable(powWitness),
		},
	}
	vk := variables.VerifierOnlyCircuitData{
		ConstantSigmasCap: toFriCap(tree0.cap()),
		CircuitDigest:     circuitDigest,
	}
	return syntheticFixture{
		common:       common,
		proof:        proof,
		vk:           vk,
		publicInputs: toGLVars(pubInputs),
	}
}

type verifierMode int

const (
	modeUint32 verifierMode = iota
	modeBoolean
)

type soundnessVerifierCircuit struct {
	Common       types.CommonCircuitData `gnark:"-"`
	Mode         verifierMode            `gnark:"-"`
	Proof        variables.Proof
	PublicInputs []gl.Variable
	VK           variables.VerifierOnlyCircuitData
}

func (c *soundnessVerifierCircuit) Define(api frontend.API) error {
	vc := verifier.NewVerifierChip(api, c.Common)
	switch c.Mode {
	case modeUint32:
		_ = vc.VerifyUint32PublicInputs(c.Proof, c.PublicInputs, c.VK)
	case modeBoolean:
		vc.VerifyBooleanPublicInputs(c.Proof, c.PublicInputs, c.VK)
	default:
		panic("unknown verifier mode")
	}
	return nil
}

func addOneModP(v gl.Variable) gl.Variable {
	p := gl.MODULUS.Uint64()
	var n uint64
	switch x := v.Limb.(type) {
	case uint64:
		n = x
	case int:
		n = uint64(x)
	case *big.Int:
		n = x.Uint64()
	default:
		panic(fmt.Sprintf("unexpected limb type %T", v.Limb))
	}
	return gl.NewVariable((n + 1) % p)
}

func addModulus(v gl.Variable) gl.Variable {
	var base big.Int
	switch x := v.Limb.(type) {
	case uint64:
		base.SetUint64(x)
	case int:
		base.SetInt64(int64(x))
	case *big.Int:
		base.Set(x)
	default:
		panic(fmt.Sprintf("unexpected limb type %T", v.Limb))
	}
	return gl.NewVariable(new(big.Int).Add(&base, gl.MODULUS))
}

func bumpField(v frontend.Variable) frontend.Variable {
	var base big.Int
	switch x := v.(type) {
	case *big.Int:
		base.Set(x)
	case uint64:
		base.SetUint64(x)
	case int:
		base.SetInt64(int64(x))
	default:
		panic(fmt.Sprintf("unexpected field type %T", v))
	}
	return new(big.Int).Add(&base, big.NewInt(1))
}

func runVerifierSoundnessSuite(t *testing.T, curve ecc.ID, transcriptVersion string, mode verifierMode, pubInputs []uint64) {
	t.Helper()
	fx := buildSyntheticFixture(t, curve, transcriptVersion, pubInputs)
	field := curve.ScalarField()

	template := &soundnessVerifierCircuit{
		Common:       fx.common,
		Mode:         mode,
		Proof:        cloneProof(fx.proof),
		PublicInputs: cloneInputs(fx.publicInputs),
		VK:           cloneVK(fx.vk),
	}
	cs, err := frontend.Compile(field, r1cs.NewBuilder, template)
	if err != nil {
		t.Fatalf("compile VerifierChip circuit: %v", err)
	}

	solve := func(p variables.Proof, pub []gl.Variable, vk variables.VerifierOnlyCircuitData) error {
		w, err := frontend.NewWitness(&soundnessVerifierCircuit{
			Common:       fx.common,
			Mode:         mode,
			Proof:        p,
			PublicInputs: pub,
			VK:           vk,
		}, field)
		if err != nil {
			return err
		}
		return cs.IsSolved(w)
	}

	// Valid baseline must pass.
	if err := solve(cloneProof(fx.proof), cloneInputs(fx.publicInputs), cloneVK(fx.vk)); err != nil {
		t.Fatalf("valid baseline proof rejected: %v", err)
	}

	type mutationCase struct {
		name   string
		mutate func(p *variables.Proof, pub *[]gl.Variable, vk *variables.VerifierOnlyCircuitData)
	}

	cases := []mutationCase{
		// Wrong public inputs.
		{
			name: "wrong_public_input_value",
			mutate: func(_ *variables.Proof, pub *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				if mode == modeBoolean {
					(*pub)[0] = gl.NewVariable(uint64(1 - pubInputs[0]))
				} else {
					(*pub)[0] = gl.NewVariable(pubInputs[0] + 1)
				}
			},
		},
		{
			name: "out_of_range_public_input",
			mutate: func(_ *variables.Proof, pub *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				if mode == modeBoolean {
					(*pub)[0] = gl.NewVariable(uint64(2))
				} else {
					(*pub)[0] = gl.NewVariable(uint64(1) << 32)
				}
			},
		},
		{
			name: "noncanonical_public_input_at_modulus",
			mutate: func(_ *variables.Proof, pub *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				(*pub)[0] = gl.NewVariable(new(big.Int).Set(gl.MODULUS))
			},
		},

		// Wrong verifier data / circuit digest.
		{
			name: "wrong_circuit_digest",
			mutate: func(_ *variables.Proof, _ *[]gl.Variable, vk *variables.VerifierOnlyCircuitData) {
				vk.CircuitDigest = bumpField(vk.CircuitDigest)
			},
		},
		{
			name: "wrong_constant_sigmas_cap",
			mutate: func(_ *variables.Proof, _ *[]gl.Variable, vk *variables.VerifierOnlyCircuitData) {
				vk.ConstantSigmasCap[0] = bumpField(vk.ConstantSigmasCap[0])
				vk.ConstantSigmasCap[1] = bumpField(vk.ConstantSigmasCap[1])
			},
		},

		// Tampered PLONK commitments and openings.
		{
			name: "tampered_wires_cap",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.WiresCap[0] = bumpField(p.WiresCap[0])
			},
		},
		{
			name: "tampered_zs_partial_products_cap",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.PlonkZsPartialProductsCap[0] = bumpField(p.PlonkZsPartialProductsCap[0])
			},
		},
		{
			name: "tampered_quotient_polys_cap",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.QuotientPolysCap[0] = bumpField(p.QuotientPolysCap[0])
			},
		},
		{
			name: "tampered_opening_constants",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.Constants[0][0] = addOneModP(p.Openings.Constants[0][0])
			},
		},
		{
			name: "tampered_opening_plonk_sigmas",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PlonkSigmas[0][0] = addOneModP(p.Openings.PlonkSigmas[0][0])
			},
		},
		{
			name: "tampered_opening_wires",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.Wires[0][0] = addOneModP(p.Openings.Wires[0][0])
			},
		},
		{
			name: "tampered_opening_plonk_zs",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PlonkZs[0][0] = addOneModP(p.Openings.PlonkZs[0][0])
			},
		},
		{
			name: "tampered_opening_plonk_zs_next",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PlonkZsNext[0][0] = addOneModP(p.Openings.PlonkZsNext[0][0])
			},
		},
		{
			name: "tampered_opening_partial_products",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PartialProducts[0][0] = addOneModP(p.Openings.PartialProducts[0][0])
			},
		},
		{
			name: "tampered_opening_quotient_polys",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.QuotientPolys[0][0] = addOneModP(p.Openings.QuotientPolys[0][0])
			},
		},

		// Malformed FRI openings, Merkle proofs, final poly, and PoW.
		{
			name: "tampered_fri_commit_phase_cap",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.CommitPhaseMerkleCaps[0][0] = bumpField(p.OpeningProof.CommitPhaseMerkleCaps[0][0])
			},
		},
		{
			name: "tampered_fri_final_poly",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.FinalPoly.Coeffs[0][0] = addOneModP(p.OpeningProof.FinalPoly.Coeffs[0][0])
			},
		},
		{
			name: "tampered_fri_pow_witness",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.PowWitness = addOneModP(p.OpeningProof.PowWitness)
			},
		},
		{
			name: "tampered_fri_initial_tree_eval",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.QueryRoundProofs[0].InitialTreesProof.EvalsProofs[1].Elements[0] =
					addOneModP(p.OpeningProof.QueryRoundProofs[0].InitialTreesProof.EvalsProofs[1].Elements[0])
			},
		},
		{
			name: "tampered_fri_initial_tree_merkle_sibling",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				s := p.OpeningProof.QueryRoundProofs[0].InitialTreesProof.EvalsProofs[0].MerkleProof.Siblings
				s[0] = bumpField(s[0])
			},
		},
		{
			name: "tampered_fri_step_eval",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.QueryRoundProofs[0].Steps[0].Evals[0][0] =
					addOneModP(p.OpeningProof.QueryRoundProofs[0].Steps[0].Evals[0][0])
			},
		},
		{
			name: "tampered_fri_step_merkle_sibling",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				s := p.OpeningProof.QueryRoundProofs[0].Steps[0].MerkleProof.Siblings
				s[0] = bumpField(s[0])
			},
		},

		// Out-of-range / non-canonical Goldilocks field elements (value + p).
		{
			name: "noncanonical_opening_constants",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.Constants[0][0] = addModulus(p.Openings.Constants[0][0])
			},
		},
		{
			name: "noncanonical_opening_plonk_sigmas",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PlonkSigmas[0][1] = addModulus(p.Openings.PlonkSigmas[0][1])
			},
		},
		{
			name: "noncanonical_opening_wires",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.Wires[0][0] = addModulus(p.Openings.Wires[0][0])
			},
		},
		{
			name: "noncanonical_opening_plonk_zs",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PlonkZs[0][0] = addModulus(p.Openings.PlonkZs[0][0])
			},
		},
		{
			name: "noncanonical_opening_plonk_zs_next",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PlonkZsNext[0][0] = addModulus(p.Openings.PlonkZsNext[0][0])
			},
		},
		{
			name: "noncanonical_opening_partial_products",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.PartialProducts[0][0] = addModulus(p.Openings.PartialProducts[0][0])
			},
		},
		{
			name: "noncanonical_opening_quotient_polys",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.Openings.QuotientPolys[0][0] = addModulus(p.Openings.QuotientPolys[0][0])
			},
		},
		{
			name: "noncanonical_fri_final_poly",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.FinalPoly.Coeffs[0][0] = addModulus(p.OpeningProof.FinalPoly.Coeffs[0][0])
			},
		},
		{
			name: "noncanonical_fri_pow_witness",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.PowWitness = addModulus(p.OpeningProof.PowWitness)
			},
		},
		{
			name: "noncanonical_fri_initial_tree_eval",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.QueryRoundProofs[0].InitialTreesProof.EvalsProofs[1].Elements[0] =
					addModulus(p.OpeningProof.QueryRoundProofs[0].InitialTreesProof.EvalsProofs[1].Elements[0])
			},
		},
		{
			name: "noncanonical_fri_step_eval",
			mutate: func(p *variables.Proof, _ *[]gl.Variable, _ *variables.VerifierOnlyCircuitData) {
				p.OpeningProof.QueryRoundProofs[0].Steps[0].Evals[0][0] =
					addModulus(p.OpeningProof.QueryRoundProofs[0].Steps[0].Evals[0][0])
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := cloneProof(fx.proof)
			pub := cloneInputs(fx.publicInputs)
			vk := cloneVK(fx.vk)
			tc.mutate(&p, &pub, &vk)
			if err := solve(p, pub, vk); err == nil {
				t.Fatalf("verifier unexpectedly accepted tampered witness for %s", tc.name)
			}
		})
	}
}

func TestVerifierSoundnessBLS381Uint32(t *testing.T) {
	runVerifierSoundnessSuite(t, ecc.BLS12_381, types.BLS381PoseidonV1, modeUint32, []uint64{1, 2, 3, 4})
}

func TestVerifierSoundnessBN254Boolean(t *testing.T) {
	runVerifierSoundnessSuite(t, ecc.BN254, types.BN254PoseidonV1, modeBoolean, []uint64{1, 0, 1, 0})
}

func TestVerifierSoundnessBN254LegacyTranscript(t *testing.T) {
	runVerifierSoundnessSuite(t, ecc.BN254, "", modeUint32, []uint64{1, 2, 3, 4})
}
