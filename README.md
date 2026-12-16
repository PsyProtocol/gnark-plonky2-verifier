# Gnark Plonky2 Verifier

This is an implementation of a [Plonky2](https://github.com/mir-protocol/plonky2) verifier in Gnark (supports Groth16 and PLONK).

Besides the verifier, there are some Gnark implementation of circuits in this repo that may be useful for other projects:

- [Goldilocks](https://github.com/cf/gnark-plonky2-verifier/blob/main/field/field.go)
- [Poseidon](https://github.com/cf/gnark-plonky2-verifier/blob/main/poseidon/poseidon.go)
- [FRI](https://github.com/cf/gnark-plonky2-verifier/blob/main/plonky2_verifier/fri.go)

## BLS12-381 Groth16 scope

The Go worker supports `CompileBLS381`, `ProveBLS381`, `VerifyBLS381` and
`ReadBLS381Phase1`. The importer checks point encodings and subgroup membership.
It does not verify the powers of tau or authenticate ceremony contributions.

Setup, proving, compilation, initialization and proof verification default to
BLS12-381. Go and C callers can append `BLS381` or `BN254` to the operation
name. Rust callers use `_bls381` or `_bn254`. For example, `CompileCircuitJSON`
and `CompileCircuitJSONBLS381` require `bls12_381_poseidon_v1`.
Use `CompileCircuitJSONBN254` for `bn254_poseidon_v1` or legacy untagged data.
A mismatched transcript fails before any keystore or output directory is created.
Generate a fresh BLS12-381 keystore before proving.
The optional PTAU path performs a local Phase 2. Proof coordinates are 48
bytes and cannot be submitted to the existing BN254 Solidity verifier.

The standalone Phase 2 ceremony uses BLS12-381 throughout. Start a new
transcript with a BLS12-381 PTAU and a commitment-free BLS12-381 R1CS.
Existing BN254 challenges, contributions and keys are incompatible.

Run the deterministic import and local Phase 2 regression without external files.

```sh
go test ./worker -run '^TestBLS381Ptau$' -count=1
```

To test a Cardano file, place `pot23_final_08.ptau` at the repository root or
set `PSY_CARDANO_PTAU_08` to its absolute path and run
`go test ./worker -run '^TestCardanoBLS381Ptau$' -count=1 -v`.

## Requirements

- [Go (1.19+)](https://go.dev/doc/install)

## Benchmark

To run the benchmark,
```
go run benchmark.go
```

## Profiling

First run the benchmark with profiling turned on
```
go run benchmark.go -profile
```

Then use the following command to generate a visualization of the pprof
```
go tool pprof --png gnark.pprof > verifier.png
```