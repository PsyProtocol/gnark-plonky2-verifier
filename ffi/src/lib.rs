use std::ffi::{CStr, CString};

mod bindings {
    #![allow(
        unused,
        non_upper_case_globals,
        non_camel_case_types,
        non_snake_case,
        // Silence "128-bit integers don't currently have a known stable ABI" warnings
        improper_ctypes,
        // Silence "constants have by default a `'static` lifetime" clippy warnings
        clippy::redundant_static_lifetimes,
        // https://github.com/rust-lang/rust-bindgen/issues/1651
        deref_nullptr,
    )]
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

// The Go exports synchronously copy input strings with C.GoString. They neither
// mutate nor retain the caller's C buffers. Keep Rust ownership across the call.
// Returned strings/structs are allocated with C.CString/C.malloc and must instead
// be released with C free, never CString::from_raw.
struct OwnedCProof(*mut bindings::Groth16ProofWithVK);

impl Drop for OwnedCProof {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                libc::free((*self.0).proof.cast());
                libc::free((*self.0).vk.cast());
                libc::free(self.0.cast());
            }
        }
    }
}

impl OwnedCProof {
    unsafe fn into_strings(self) -> (String, String) {
        assert!(!self.0.is_null(), "Go returned a null proof container");
        let proof = (*self.0).proof;
        let vk = (*self.0).vk;
        assert!(!proof.is_null() && !vk.is_null(), "Go returned a null proof string");
        (
            CStr::from_ptr(proof).to_string_lossy().into_owned(),
            CStr::from_ptr(vk).to_string_lossy().into_owned(),
        )
        // Drop also releases both buffers when conversion unwinds.
    }
}

struct OwnedCString(*mut std::os::raw::c_char);

impl Drop for OwnedCString {
    fn drop(&mut self) {
        unsafe { libc::free(self.0.cast()) }
    }
}

impl OwnedCString {
    unsafe fn into_string(self) -> String {
        assert!(!self.0.is_null(), "Go returned a null string");
        CStr::from_ptr(self.0).to_string_lossy().into_owned()
    }
}

// The unsuffixed API always targets BLS12-381. BN254 callers must opt in.
macro_rules! proof_api {
    ($name:ident, $symbol:ident $(, $arg:ident)+) => {
        pub fn $name($($arg: &str),+) -> (String, String) {
            $(let $arg = match CString::new($arg) {
                Ok(value) => value,
                Err(err) => return (format!("error: {err}"), String::new()),
            };)+
            unsafe {
                OwnedCProof(bindings::$symbol($($arg.as_ptr().cast_mut()),+)).into_strings()
            }
        }
    };
}

macro_rules! circuit_api {
    ($name:ident, $symbol:ident $(, $arg:ident)+) => {
        pub fn $name($($arg: &str),+) -> Result<(), String> {
            $(let $arg = CString::new($arg).map_err(|e| e.to_string())?;)+
            let error = unsafe {
                OwnedCString(bindings::$symbol($($arg.as_ptr().cast_mut()),+)).into_string()
            };
            if error.is_empty() { Ok(()) } else { Err(error) }
        }
    };
}

proof_api!(generate_groth16_proof_bls381, GenerateGroth16ProofBLS381, common, proof, verifier, keystore);
proof_api!(generate_groth16_proof_bn254, GenerateGroth16ProofBN254, common, proof, verifier, keystore);
pub use generate_groth16_proof_bls381 as generate_groth16_proof;

proof_api!(generate_groth16_proof_from_phase1_bls381, GenerateGroth16ProofFromPhase1BLS381, common, proof, verifier, keystore, phase1);
proof_api!(generate_groth16_proof_from_phase1_bn254, GenerateGroth16ProofFromPhase1BN254, common, proof, verifier, keystore, phase1);
pub use generate_groth16_proof_from_phase1_bls381 as generate_groth16_proof_from_phase1;

circuit_api!(setup_groth16_bls381, SetupGroth16BLS381, common, proof, verifier, keystore);
circuit_api!(setup_groth16_bn254, SetupGroth16BN254, common, proof, verifier, keystore);
pub use setup_groth16_bls381 as setup_groth16;

circuit_api!(setup_groth16_from_phase1_bls381, SetupGroth16FromPhase1BLS381, common, proof, verifier, keystore, phase1);
circuit_api!(setup_groth16_from_phase1_bn254, SetupGroth16FromPhase1BN254, common, proof, verifier, keystore, phase1);
pub use setup_groth16_from_phase1_bls381 as setup_groth16_from_phase1;

circuit_api!(compile_groth16_circuit_bls381, CompileGroth16CircuitBLS381, common, proof, verifier, output);
circuit_api!(compile_groth16_circuit_bn254, CompileGroth16CircuitBN254, common, proof, verifier, output);
pub use compile_groth16_circuit_bls381 as compile_groth16_circuit;

pub use generate_groth16_proof_bls381 as generate_groth16_proof_from_json;
pub use generate_groth16_proof_bls381 as generate_groth16_proof_from_json_bls381;
pub use generate_groth16_proof_bn254 as generate_groth16_proof_from_json_bn254;

/// Verify a BLS12-381 proof against a trusted verifying key.
pub fn verify_groth16_proof(proof: &str, vk: &str) -> String {
    verify_groth16_proof_bls381(proof, vk)
}

pub fn verify_groth16_proof_bls381(proof: &str, vk: &str) -> String {
    verify_with(proof, vk, bindings::VerifyGroth16ProofBLS381)
}

pub fn verify_groth16_proof_bn254(proof: &str, vk: &str) -> String {
    verify_with(proof, vk, bindings::VerifyGroth16ProofBN254)
}

fn verify_with(
    proof: &str,
    vk: &str,
    verify: unsafe extern "C" fn(*mut libc::c_char, *mut libc::c_char) -> *mut libc::c_char,
) -> String {
    let (Ok(proof), Ok(vk)) = (CString::new(proof), CString::new(vk)) else {
        return "false".into();
    };
    unsafe { OwnedCString(verify(proof.as_ptr().cast_mut(), vk.as_ptr().cast_mut())).into_string() }
}

pub fn initialize_bls381(key_path: &str) -> Result<(), String> {
    initialize_with(key_path, bindings::InitializeBLS381)
}

pub fn initialize_bn254(key_path: &str) -> Result<(), String> {
    initialize_with(key_path, bindings::InitializeBN254)
}

fn initialize_with(
    key_path: &str,
    load: unsafe extern "C" fn(*mut libc::c_char) -> *mut libc::c_char,
) -> Result<(), String> {
    let path = CString::new(key_path).map_err(|e| e.to_string())?;
    let result = unsafe { OwnedCString(load(path.as_ptr().cast_mut())).into_string() };
    if result.is_empty() { Ok(()) } else { Err(result) }
}

/// Load a BLS12-381 keystore. Use initialize_bls381 for recoverable errors.
pub fn initialize(key_path: &str) {
    initialize_bls381(key_path).expect("failed to initialize BLS12-381 keystore");
}

/// Export the BLS12-381 Groth16 verifier, or an `error:` message on failure.
/// Node verifiers take `verifyProof(bytes,uint256[2])` with a 384-byte proof.
pub fn export_solidity_verifier(keystore_path: &str) -> String {
    let c_keystore_path = CString::new(keystore_path).unwrap();
    unsafe {
        let c_result = bindings::ExportSolidityVerifier(c_keystore_path.as_ptr().cast_mut());
        OwnedCString(c_result).into_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_groth16_proof_test() {
        let path = "/tmp/plonky2_proof/0/";
        generate_groth16_proof(
            &std::fs::read_to_string(format!("{}{}", path, "common_circuit_data.json")).unwrap(),
            &std::fs::read_to_string(format!("{}{}", path, "proof_with_public_inputs.json")).unwrap(),
            &std::fs::read_to_string(format!("{}{}", path, "verifier_only_circuit_data.json")).unwrap(),
            "/tmp/groth16-keystore/0/"
        );
    }

    #[test]
    fn curve_mismatch_before_io() {
        let bn = r#"{"transcript_version":"bn254_poseidon_v1"}"#;
        let bls = r#"{"transcript_version":"bls12_381_poseidon_v1"}"#;
        let dir = std::env::temp_dir().join(format!("curve-mismatch-{}", std::process::id()));
        let path = dir.to_str().unwrap();
        for error in [
            setup_groth16(bn, "", "", path),
            setup_groth16_from_phase1(bn, "", "", path, "missing.ptau"),
            compile_groth16_circuit(bn, "", "", path),
            setup_groth16_bn254(bls, "", "", path),
            setup_groth16_from_phase1_bn254(bls, "", "", path, "missing.ptau"),
            compile_groth16_circuit_bn254(bls, "", "", path),
        ] {
            assert!(error.unwrap_err().contains("transcript"));
        }
        for (proof, vk) in [
            generate_groth16_proof(bn, "", "", path),
            generate_groth16_proof_from_phase1(bn, "", "", path, "missing.ptau"),
            generate_groth16_proof_bn254(bls, "", "", path),
            generate_groth16_proof_from_phase1_bn254(bls, "", "", path, "missing.ptau"),
        ] {
            assert!(proof.starts_with("error: transcript"));
            assert!(vk.is_empty());
        }
        assert!(!dir.exists());
    }

    #[test]
    fn verify_groth16_proof_test() {
        // Proof and VK pairs from worker.TestExplicitCurveAPI (x=3, public inputs 9 and 4).
        let (bls, bls_vk) = include_str!("../tests/fixtures/bls381.jsonl").split_once('\n').unwrap();
        let (bn, bn_vk) = include_str!("../tests/fixtures/bn254.jsonl").split_once('\n').unwrap();
        assert_eq!(verify_groth16_proof(bls, bls_vk), "true");
        assert_eq!(verify_groth16_proof_bls381(bls, bls_vk), "true");
        assert_eq!(verify_groth16_proof_bn254(bn, bn_vk), "true");
        assert_eq!(verify_groth16_proof(bn, bn_vk), "false");
        assert_eq!(verify_groth16_proof_bn254(bls, bls_vk), "false");
        assert_eq!(verify_groth16_proof_bls381(bls, bn_vk), "false");
    }
}

/// Run the circuit-specific multi-party Groth16 Phase 2 init operation.
pub fn init_groth16_phase2(r1cs: &str, ptau: &str, output: &str) -> Result<(), String> {
    let r1cs = CString::new(r1cs).map_err(|e| e.to_string())?;
    let ptau = CString::new(ptau).map_err(|e| e.to_string())?;
    let output = CString::new(output).map_err(|e| e.to_string())?;
    let result = unsafe { OwnedCString(bindings::InitGroth16Phase2(r1cs.as_ptr().cast_mut(), ptau.as_ptr().cast_mut(), output.as_ptr().cast_mut())).into_string() };
    if result.is_empty() { Ok(()) } else { Err(result) }
}

/// Run the circuit-specific multi-party Groth16 Phase 2 contribute operation.
pub fn contribute_groth16_phase2(challenge: &str, response: &str) -> Result<(), String> {
    let challenge = CString::new(challenge).map_err(|e| e.to_string())?;
    let response = CString::new(response).map_err(|e| e.to_string())?;
    let result = unsafe { OwnedCString(bindings::ContributeGroth16Phase2(challenge.as_ptr().cast_mut(), response.as_ptr().cast_mut())).into_string() };
    if result.is_empty() { Ok(()) } else { Err(result) }
}

/// Run the circuit-specific multi-party Groth16 Phase 2 verify operation.
pub fn verify_groth16_phase2(directory: &str, ptau: &str, r1cs: &str) -> Result<(), String> {
    let directory = CString::new(directory).map_err(|e| e.to_string())?;
    let ptau = CString::new(ptau).map_err(|e| e.to_string())?;
    let r1cs = CString::new(r1cs).map_err(|e| e.to_string())?;
    let result = unsafe { OwnedCString(bindings::VerifyGroth16Phase2(directory.as_ptr().cast_mut(), ptau.as_ptr().cast_mut(), r1cs.as_ptr().cast_mut())).into_string() };
    if result.is_empty() { Ok(()) } else { Err(result) }
}

/// Run the circuit-specific multi-party Groth16 Phase 2 export operation.
pub fn export_groth16_phase2(directory: &str, ptau: &str, r1cs: &str, output: &str) -> Result<(), String> {
    let directory = CString::new(directory).map_err(|e| e.to_string())?;
    let ptau = CString::new(ptau).map_err(|e| e.to_string())?;
    let r1cs = CString::new(r1cs).map_err(|e| e.to_string())?;
    let output = CString::new(output).map_err(|e| e.to_string())?;
    let result = unsafe { OwnedCString(bindings::ExportGroth16Phase2(directory.as_ptr().cast_mut(), ptau.as_ptr().cast_mut(), r1cs.as_ptr().cast_mut(), output.as_ptr().cast_mut())).into_string() };
    if result.is_empty() { Ok(()) } else { Err(result) }
}

#[cfg(test)]
mod phase2_tests {
    use super::*;

    #[test]
    fn phase2_errors_cross_ffi() {
        assert!(init_groth16_phase2("/missing/circuit", "/missing/ptau", "/missing/output").is_err());
        assert!(contribute_groth16_phase2("/missing/challenge", "/missing/response").is_err());
        assert!(verify_groth16_phase2("/missing/transcript", "/missing/ptau", "/missing/circuit").is_err());
        assert!(export_groth16_phase2("/missing/transcript", "/missing/ptau", "/missing/circuit", "/missing/keys").is_err());
    }

    #[test]
    fn phase2_two_contributions_cross_ffi() {
        let Some(root) = std::env::var_os("PSY_PHASE2_FIXTURE_OUT") else { return };
        let root = std::path::PathBuf::from(root);
        let path = |name: &str| root.join(name).to_str().unwrap().to_owned();
        let circuit = path("circuit_groth16.bin");
        let ptau = path("phase1.ptau");
        let transcript = path("rust-transcript");
        init_groth16_phase2(&circuit, &ptau, &transcript).unwrap();
        let challenge = path("rust-transcript/challenge_0000.bin");
        let first = path("rust-transcript/response_0001.bin");
        let second = path("rust-transcript/response_0002.bin");
        contribute_groth16_phase2(&challenge, &first).unwrap();
        contribute_groth16_phase2(&first, &second).unwrap();
        let transcript_path = path("rust-transcript/transcript.json");
        let original_record = std::fs::read(&transcript_path).unwrap();
        assert!(verify_groth16_phase2(&transcript, "", "").is_err());
        assert!(verify_groth16_phase2(&transcript, &ptau, "").is_err());
        assert_eq!(std::fs::read(&transcript_path).unwrap(), original_record);
        verify_groth16_phase2(&transcript, &ptau, &circuit).unwrap();
        export_groth16_phase2(&transcript, &ptau, &circuit, &path("rust-keys")).unwrap();
        assert!(std::path::Path::new(&path("rust-keys/vk_groth16.bin")).is_file());
        assert!(contribute_groth16_phase2(&challenge, &first).is_err());
    }
}

fn phase2_result(error: *mut std::os::raw::c_char) -> Result<(), String> {
    // phase2Result always returns a new C string, even on success.
    let message = unsafe { OwnedCString(error).into_string() };
    if message.is_empty() { Ok(()) } else { Err(message) }
}

/// Check the canonical encoding and public key of a Phase 2 chain head.
/// This does not establish the origin of the challenge.
pub fn validate_phase2(challenge: &[u8]) -> Result<(), String> {
    unsafe { phase2_result(bindings::ValidatePhase2(challenge.as_ptr().cast_mut(), challenge.len(), 0)) }
}

/// Additionally require the initial generator values and empty update proof.
pub fn validate_initial_phase2(challenge: &[u8]) -> Result<(), String> {
    unsafe { phase2_result(bindings::ValidatePhase2(challenge.as_ptr().cast_mut(), challenge.len(), 1)) }
}

/// Return a fresh public response to an initial challenge or previous response.
pub fn contribute_phase2(challenge: &[u8]) -> Result<Vec<u8>, String> {
    // Only the first contribution increases the length, by one SHA-256 digest.
    let capacity = challenge.len().checked_add(32).ok_or("Phase 2 input too large")?;
    let mut response = vec![0; capacity];
    let mut written = 0;
    // Go reads the input synchronously and copies at most capacity bytes into Rust memory.
    unsafe {
        phase2_result(bindings::ContributePhase2(
            challenge.as_ptr().cast_mut(), challenge.len(), response.as_mut_ptr(), capacity, &mut written,
        ))?;
    }
    response.truncate(written);
    Ok(response)
}

/// Verify one response against an already authenticated head.
/// Use verify_groth16_phase2 for the transcript and frozen input checks.
pub fn verify_phase2(challenge: &[u8], response: &[u8]) -> Result<(), String> {
    unsafe {
        phase2_result(bindings::VerifyPhase2(
            challenge.as_ptr().cast_mut(), challenge.len(), response.as_ptr().cast_mut(), response.len(),
        ))
    }
}

/// Local tests only. Each index (0..=3) selects a small independent circuit.
#[cfg(feature = "phase2-test")]
pub fn create_test_phase2(index: u32) -> Result<Vec<u8>, String> {
    let mut challenge = vec![0; 4096];
    let mut written = 0;
    unsafe {
        phase2_result(bindings::CreateTestPhase2(
            index, challenge.as_mut_ptr(), challenge.len(), &mut written,
        ))?;
    }
    challenge.truncate(written);
    Ok(challenge)
}

/// Serve these two assets together from the coordinator.
#[cfg(feature = "phase2-wasm")]
pub const PHASE2_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/contribute.wasm"));
#[cfg(feature = "phase2-wasm")]
pub const PHASE2_WASM_EXEC_JS: &str = include_str!(concat!(env!("OUT_DIR"), "/wasm_exec.js"));
