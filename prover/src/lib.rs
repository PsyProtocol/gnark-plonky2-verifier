use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2::plonk::circuit_data::CircuitData;
use plonky2::plonk::config::PoseidonGoldilocksConfig;
use plonky2::plonk::proof::ProofWithPublicInputs;

mod wrapper;
pub use wrapper::{Bls381Output, Bls381Wrapper, Bn254Output, Bn254Wrapper};

pub mod parameters;

pub mod fr;
pub mod fr_bn254;
pub mod logger;
pub mod plonky2_config;
pub mod poseidon_bls12_381;
pub mod poseidon_bls12_381_constants;
pub mod poseidon_bn254;
pub mod poseidon_bn254_constants;

pub type F = GoldilocksField;
pub type C = PoseidonGoldilocksConfig;
pub const D: usize = 2;

pub use wrap_plonky2_proof_bls381 as wrap_plonky2_proof;

/// Prove using an existing BLS12-381 keystore.
pub fn wrap_plonky2_proof_bls381(
    circuit_data: CircuitData<F, C, D>,
    proof: &ProofWithPublicInputs<F, C, D>,
    save_wrapped_data_path: Option<&str>,
    id: &str,
) -> anyhow::Result<(String, String)> {
    circuit_data.verify(proof.clone())?;
    let wrapped = Bls381Wrapper::build(circuit_data)?.prove(proof)?;
    if let Some(path) = save_wrapped_data_path {
        wrapped.save(path)?;
    }
    generate_groth16_proof_from_json_bls381(
        &wrapped.common_json()?, &wrapped.proof_json()?, &wrapped.verifier_json()?, id,
    )
}

pub fn wrap_plonky2_proof_bn254(
    circuit_data: CircuitData<F, C, D>,
    proof: &ProofWithPublicInputs<F, C, D>,
    save_wrapped_data_path: Option<&str>,
    id: &str,
) -> anyhow::Result<(String, String)> {
    circuit_data.verify(proof.clone())?;
    let wrapped = Bn254Wrapper::build(circuit_data)?.prove(proof)?;
    if let Some(path) = save_wrapped_data_path {
        wrapped.save(path)?;
    }
    generate_groth16_proof_from_json_bn254(
        &wrapped.common_json()?, &wrapped.proof_json()?, &wrapped.verifier_json()?, id,
    )
}

pub use initialize_bls381 as initialize;
pub use verify_groth16_proof_bls381 as verify_groth16_proof;

pub fn verify_groth16_proof_bls381(proof: &str, vk: &str) -> anyhow::Result<bool> {
    Ok(gnark_plonky2_verifier_ffi::verify_groth16_proof_bls381(proof, vk) == "true")
}

pub fn verify_groth16_proof_bn254(proof: &str, vk: &str) -> anyhow::Result<bool> {
    Ok(gnark_plonky2_verifier_ffi::verify_groth16_proof_bn254(proof, vk) == "true")
}

pub fn initialize_bls381(key_path: &str) -> anyhow::Result<()> {
    gnark_plonky2_verifier_ffi::initialize_bls381(key_path).map_err(anyhow::Error::msg)
}

pub fn initialize_bn254(key_path: &str) -> anyhow::Result<()> {
    gnark_plonky2_verifier_ffi::initialize_bn254(key_path).map_err(anyhow::Error::msg)
}

pub fn export_solidity_verifier(keystore_path: &str) -> anyhow::Result<String> {
    let sol = gnark_plonky2_verifier_ffi::export_solidity_verifier(keystore_path);
    if sol.starts_with("error:") {
        anyhow::bail!("export_solidity_verifier failed: {}", sol);
    }
    Ok(sol)
}

pub use generate_groth16_proof_from_json_bls381 as generate_groth16_proof_from_json;

pub fn generate_groth16_proof_from_json_bls381(
    common: &str, proof: &str, verifier: &str, keystore: &str,
) -> anyhow::Result<(String, String)> {
    proof_result(gnark_plonky2_verifier_ffi::generate_groth16_proof_bls381(
        common, proof, verifier, keystore,
    ))
}

pub fn generate_groth16_proof_from_json_bn254(
    common: &str, proof: &str, verifier: &str, keystore: &str,
) -> anyhow::Result<(String, String)> {
    proof_result(gnark_plonky2_verifier_ffi::generate_groth16_proof_bn254(
        common, proof, verifier, keystore,
    ))
}

fn proof_result((proof, vk): (String, String)) -> anyhow::Result<(String, String)> {
    if proof.starts_with("error:") {
        anyhow::bail!("generate_groth16_proof_from_json failed: {}", proof);
    }
    if vk.starts_with("error:") {
        anyhow::bail!("generate_groth16_proof_from_json failed: {}", vk);
    }
    Ok((proof, vk))
}

#[cfg(test)]
mod tests {
    use plonky2::field::types::Field;
    use plonky2::iop::witness::PartialWitness;
    use plonky2::iop::witness::WitnessWrite;
    use plonky2::plonk::circuit_builder::CircuitBuilder;
    use plonky2::plonk::circuit_data::CircuitConfig;

    use super::*;

    fn test_prover(save_wrapped_data_path: Option<&str>, id: &str) -> anyhow::Result<()> {
        logger::setup_logger();
        // config defines number of wires of gates, FRI strategies etc.
        let config = CircuitConfig::standard_recursion_config();

        // We use GoldilocksField as circuit arithmetization
        type F = GoldilocksField;

        // We use Poseidon hash on GoldilocksField as FRI hasher
        type C = PoseidonGoldilocksConfig;

        // We use the degree D extension Field when soundness is required.
        const D: usize = 2;

        tracing::info!("prove that the prover knows x such that x^2 - 2x + 1 = 0");
        let mut builder = CircuitBuilder::<F, D>::new(config.clone());

        let x_t = builder.add_virtual_target();
        let minus_x_t = builder.neg(x_t);
        let minus_2x_t = builder.mul_const(F::from_canonical_u64(2), minus_x_t);
        let x2_t = builder.exp_u64(x_t, 2);
        let one_t = builder.one();
        let zero_t = builder.zero();
        let poly_t = builder.add_many(&[x2_t, minus_2x_t, one_t]);
        builder.connect(poly_t, zero_t); // x^2 - 2x + 1 = 0
        for i in 0..224 {
            builder.register_public_input(if i & 1 == 1 { one_t } else { zero_t });
        }
        for _i in 224..256 {
            builder.register_public_input(zero_t);
        }
        for i in 256..480 {
            builder.register_public_input(if i & 1 == 1 { one_t } else { zero_t });
        }
        for _i in 480..512 {
            builder.register_public_input(zero_t);
        }

        tracing::info!("compiling circuits...");
        let data = builder.build::<C>();
        let mut pw = PartialWitness::<F>::new();
        tracing::info!("setting witness...");
        pw.set_target(x_t, GoldilocksField(1))?; // set x = 1

        tracing::info!("proving...");
        let proof = data.prove(pw)?;
        tracing::info!("verifying...");
        data.verify(proof.clone())?;
        tracing::info!("done!");
        // tracing::info!("original public inputs: {:?}", proof.public_inputs);

        tracing::info!("compiling wrapping circuits...");
        let (g16_proof, g16_vk) = wrap_plonky2_proof_bn254(data, &proof, save_wrapped_data_path, id)?;
        tracing::info!("done!");

        println!("proof {}", g16_proof);
        println!("vk {}", g16_vk);

        assert!(verify_groth16_proof_bn254(&g16_proof, &g16_vk)?);

        Ok(())
    }

    #[test]
    fn test_setup_once() {
        let dir = std::env::temp_dir().join(format!("gnark-packed-wrapper-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let keystore = dir.to_str().unwrap();
        test_prover(None, keystore).unwrap();
        initialize_bn254(keystore).unwrap();
        test_prover(None, keystore).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
