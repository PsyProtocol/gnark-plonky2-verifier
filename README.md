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

## Phase 2 contributors and coordinators

The `gnark-plonky2-verifier-ffi` crate in `ffi/` accepts canonical, compressed
BLS12-381 Phase 2 bytes for commitment-free circuits. The existing file APIs
remain available. Rust callers can use the following functions without
creating a contribution directory.

| Rust function | Use |
|---|---|
| `validate_initial_phase2(&[u8])` | Check initial challenge encoding, generators and empty proof. |
| `validate_phase2(&[u8])` | Check the shape of a challenge or previous response. |
| `contribute_phase2(&[u8])` | Generate a fresh contribution locally and return public response bytes. |
| `verify_phase2(&[u8], &[u8])` | Check a single response against a trusted head. |
| `create_test_phase2(index)` | Generate a small local challenge, indices 0 through 3. Requires the opt-in `phase2-test` feature. |

Only advance the head if verification succeeds and the predecessor is still
current. Apply upload limits before decoding. For final acceptance, run
`verify_groth16_phase2` on the full transcript with the frozen PTAU and R1CS.
A single transition check cannot establish the origin of a challenge.

Enable `phase2-wasm` on the native Rust crate to build and embed both assets
with the same Go toolchain. Serve `PHASE2_WASM` as `application/wasm` and
`PHASE2_WASM_EXEC_JS` as `text/javascript`. In a dedicated Web Worker, load
the runtime script, construct `const go = new Go()`, instantiate the module
with `go.importObject` and call `go.run(instance)`. The program registers
`self.contribute(Uint8Array)` synchronously and keeps running. It returns a
public Uint8Array or null on failure. Terminate the worker after each call.
The coordinator needs no Go source or separate Go service. Building the
crate still requires Go and a native C toolchain.

For the single-circuit worker pool, see `cmd/phase2wasm/batch_js.go` and
`psy-ceremony/web/worker.js`. One leader binds the update proof to the
verified SHA-256 of the entire compressed challenge. Up to seven helper
instances generate ephemeral public keys and receive individually sealed
HPKE messages. Keep the WASM, scripts and worker creation in the same
trusted application. The envelopes protect the scalar in transit and do
not authenticate the origin of the scripts or public keys. Each instance
processes at most 1,024 points per call. Discard partial output on errors
and terminate all workers after a response or cancellation.

Run the WASM batch tests with the Go toolchain specified in go.mod and Node.js.

```sh
GOMAXPROCS=1 GOOS=js GOARCH=wasm CGO_ENABLED=0 go test -exec="$(go env GOROOT)/lib/wasm/go_js_wasm_exec" ./cmd/phase2wasm
```

Run the Rust interoperability tests from this repository root. The WASM
test uses Node.js with Web Crypto.

```sh
cargo test --manifest-path ffi/Cargo.toml --features phase2-test,phase2-wasm --test phase2 -- --include-ignored
```

## Requirements

- [Go](https://go.dev/doc/install) with the toolchain version specified in `go.mod` (currently 1.26.8)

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