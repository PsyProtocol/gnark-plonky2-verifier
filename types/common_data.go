package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"

	gl "github.com/cf/gnark-plonky2-verifier/goldilocks"
	"github.com/cf/gnark-plonky2-verifier/plonk/gates"
)

const BLS381PoseidonV1 = "bls12_381_poseidon_v1"
const BN254PoseidonV1 = "bn254_poseidon_v1"

type CommonCircuitDataRaw struct {
	TranscriptVersion   string `json:"transcript_version,omitempty"`
	PublicInputEncoding string `json:"public_input_encoding,omitempty"`
	Config              struct {
		NumWires                uint64 `json:"num_wires"`
		NumRoutedWires          uint64 `json:"num_routed_wires"`
		NumConstants            uint64 `json:"num_constants"`
		UseBaseArithmeticGate   bool   `json:"use_base_arithmetic_gate"`
		SecurityBits            uint64 `json:"security_bits"`
		NumChallenges           uint64 `json:"num_challenges"`
		ZeroKnowledge           bool   `json:"zero_knowledge"`
		MaxQuotientDegreeFactor uint64 `json:"max_quotient_degree_factor"`
		FriConfig               struct {
			RateBits          uint64 `json:"rate_bits"`
			CapHeight         uint64 `json:"cap_height"`
			ProofOfWorkBits   uint64 `json:"proof_of_work_bits"`
			ReductionStrategy json.RawMessage `json:"reduction_strategy"`
			NumQueryRounds uint64 `json:"num_query_rounds"`
		} `json:"fri_config"`
	} `json:"config"`
	FriParams struct {
		Config struct {
			RateBits          uint64 `json:"rate_bits"`
			CapHeight         uint64 `json:"cap_height"`
			ProofOfWorkBits   uint64 `json:"proof_of_work_bits"`
			ReductionStrategy json.RawMessage `json:"reduction_strategy"`
			NumQueryRounds uint64 `json:"num_query_rounds"`
		} `json:"config"`
		Hiding             bool     `json:"hiding"`
		DegreeBits         uint64   `json:"degree_bits"`
		ReductionArityBits []uint64 `json:"reduction_arity_bits"`
	} `json:"fri_params"`
	Gates         []string `json:"gates"`
	SelectorsInfo struct {
		SelectorIndices []uint64 `json:"selector_indices"`
		Groups          []struct {
			Start uint64 `json:"start"`
			End   uint64 `json:"end"`
		} `json:"groups"`
	} `json:"selectors_info"`
	QuotientDegreeFactor uint64   `json:"quotient_degree_factor"`
	NumGateConstraints   uint64   `json:"num_gate_constraints"`
	NumConstants         uint64   `json:"num_constants"`
	NumPublicInputs      uint64   `json:"num_public_inputs"`
	KIs                  []uint64 `json:"k_is"`
	NumPartialProducts   uint64   `json:"num_partial_products"`
}

func ReadCommonCircuitData(path string) CommonCircuitData {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return ReadCommonCircuitDataRaw(string(data))
}

// Rust serializes an externally tagged enum. Read the tag separately so
// duplicate keys cannot silently replace an earlier transcript parameter.
func parseReductionStrategy(raw json.RawMessage) (FriReductionStrategy, error) {
	var strategy FriReductionStrategy
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return strategy, errors.New("expected reduction_strategy object")
	}
	tag, err := decoder.Token()
	if err != nil {
		return strategy, err
	}
	switch tag {
	case "ConstantArityBits", "Fixed":
		var values []*uint64
		if err := decoder.Decode(&values); err != nil || values == nil {
			return strategy, fmt.Errorf("invalid %s array", tag)
		}
		bits := make([]uint64, len(values))
		for i, value := range values {
			if value == nil {
				return strategy, fmt.Errorf("null %s parameter", tag)
			}
			bits[i] = *value
		}
		if tag == "Fixed" {
			strategy.FixedArityBits = bits
		} else {
			if len(bits) != 2 {
				return strategy, errors.New("ConstantArityBits requires two parameters")
			}
			strategy.Variant = 1
			strategy.ArityBits, strategy.FinalPolyBits = bits[0], bits[1]
		}
	case "MinSize":
		strategy.Variant = 2
		// Rust serializes None as zero when observing the transcript.
		if err := decoder.Decode(&strategy.MaxArityBits); err != nil {
			return strategy, err
		}
	default:
		return strategy, fmt.Errorf("unknown reduction_strategy variant %v", tag)
	}
	if decoder.More() {
		return strategy, errors.New("expected exactly one reduction_strategy variant")
	}
	return strategy, nil
}

func ReadCommonCircuitDataRaw(data string) CommonCircuitData {
	common, err := ParseCommonCircuitData(data)
	if err != nil {
		panic(err)
	}
	return common
}

// ParseCommonCircuitData decodes wrapper metadata without panicking on invalid input.
func ParseCommonCircuitData(data string) (CommonCircuitData, error) {
	var raw CommonCircuitDataRaw
	if err := json.Unmarshal([]byte(data), &raw); err != nil {
		return CommonCircuitData{}, err
	}
	if raw.FriParams.Hiding {
		return CommonCircuitData{}, errors.New("FRI hiding is unsupported")
	}

	config, params := raw.Config.FriConfig, raw.FriParams.Config
	strategy, err := parseReductionStrategy(config.ReductionStrategy)
	if err != nil {
		return CommonCircuitData{}, fmt.Errorf("config.fri_config.reduction_strategy: %w", err)
	}
	other, err := parseReductionStrategy(params.ReductionStrategy)
	if err != nil {
		return CommonCircuitData{}, fmt.Errorf("fri_params.config.reduction_strategy: %w", err)
	}
	if !reflect.DeepEqual(strategy, other) || config.CapHeight != params.CapHeight || config.RateBits != params.RateBits ||
		config.NumQueryRounds != params.NumQueryRounds || config.ProofOfWorkBits != params.ProofOfWorkBits {
		return CommonCircuitData{}, errors.New("inconsistent FRI configurations")
	}
	degree := raw.FriParams.DegreeBits
	if degree > gl.TWO_ADICITY || config.RateBits > gl.TWO_ADICITY-degree {
		return CommonCircuitData{}, errors.New("FRI domain exceeds Goldilocks two-adicity")
	}
	for _, bits := range raw.FriParams.ReductionArityBits {
		if bits > degree {
			return CommonCircuitData{}, errors.New("FRI reduction arity exceeds remaining degree bits")
		}
		degree -= bits
	}
	if config.CapHeight > degree+config.RateBits {
		return CommonCircuitData{}, errors.New("FRI cap_height exceeds reduced domain")
	}
	for _, id := range raw.Gates {
		if err := gates.ValidateCosetInterpolationGate(id); err != nil {
			return CommonCircuitData{}, err
		}
	}

	var commonCircuitData CommonCircuitData
	commonCircuitData.TranscriptVersion = raw.TranscriptVersion
	commonCircuitData.PublicInputEncoding = raw.PublicInputEncoding
	commonCircuitData.Config.NumWires = raw.Config.NumWires
	commonCircuitData.Config.NumRoutedWires = raw.Config.NumRoutedWires
	commonCircuitData.Config.NumConstants = raw.Config.NumConstants
	commonCircuitData.Config.UseBaseArithmeticGate = raw.Config.UseBaseArithmeticGate
	commonCircuitData.Config.SecurityBits = raw.Config.SecurityBits
	commonCircuitData.Config.NumChallenges = raw.Config.NumChallenges
	commonCircuitData.Config.ZeroKnowledge = raw.Config.ZeroKnowledge
	commonCircuitData.Config.MaxQuotientDegreeFactor = raw.Config.MaxQuotientDegreeFactor

	commonCircuitData.Config.FriConfig.RateBits = raw.Config.FriConfig.RateBits
	commonCircuitData.Config.FriConfig.CapHeight = raw.Config.FriConfig.CapHeight
	commonCircuitData.Config.FriConfig.ProofOfWorkBits = raw.Config.FriConfig.ProofOfWorkBits
	commonCircuitData.Config.FriConfig.NumQueryRounds = raw.Config.FriConfig.NumQueryRounds
	commonCircuitData.Config.FriConfig.ReductionStrategy = strategy

	commonCircuitData.FriParams.DegreeBits = raw.FriParams.DegreeBits
	commonCircuitData.DegreeBits = raw.FriParams.DegreeBits
	commonCircuitData.FriParams.Config.RateBits = raw.FriParams.Config.RateBits
	commonCircuitData.FriParams.Config.CapHeight = raw.FriParams.Config.CapHeight
	commonCircuitData.FriParams.Config.ProofOfWorkBits = raw.FriParams.Config.ProofOfWorkBits
	commonCircuitData.FriParams.Config.NumQueryRounds = raw.FriParams.Config.NumQueryRounds
	commonCircuitData.FriParams.Config.ReductionStrategy = other
	commonCircuitData.FriParams.ReductionArityBits = raw.FriParams.ReductionArityBits

	commonCircuitData.GateIds = raw.Gates

	selectorGroupStart := []uint64{}
	selectorGroupEnd := []uint64{}
	for _, group := range raw.SelectorsInfo.Groups {
		selectorGroupStart = append(selectorGroupStart, group.Start)
		selectorGroupEnd = append(selectorGroupEnd, group.End)
	}

	commonCircuitData.SelectorsInfo = *gates.NewSelectorsInfo(
		raw.SelectorsInfo.SelectorIndices,
		selectorGroupStart,
		selectorGroupEnd,
	)

	commonCircuitData.QuotientDegreeFactor = raw.QuotientDegreeFactor
	commonCircuitData.NumGateConstraints = raw.NumGateConstraints
	commonCircuitData.NumConstants = raw.NumConstants
	commonCircuitData.NumPublicInputs = raw.NumPublicInputs
	commonCircuitData.KIs = raw.KIs
	commonCircuitData.NumPartialProducts = raw.NumPartialProducts

	return commonCircuitData, nil
}
