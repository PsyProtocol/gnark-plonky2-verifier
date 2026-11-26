//! Mirrors the hash and degree-standardization layers of plonky2x's wrapper.
//! Its pinned WrappedCircuit::build constructs all three builders with the
//! default config, so configure the final recursive verifier here.
use anyhow::Result;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder as PlonkBuilder;
use plonky2::plonk::circuit_data::{CircuitConfig, CircuitData};
use plonky2::plonk::proof::ProofWithPublicInputs;
use plonky2x::backend::circuit::{CircuitBuild, PlonkParameters};
use plonky2x::backend::wrapper::wrap::WrappedOutput;
use plonky2x::frontend::builder::CircuitBuilder;
use plonky2x::frontend::vars::{ByteVariable, CircuitVariable, Variable};
use plonky2x::prelude::DefaultParameters;

use crate::parameters::Groth16WrapperParameters;
use crate::{C, D, F};

pub(super) fn prove(
    data: CircuitData<F, C, D>,
    proof: &ProofWithPublicInputs<F, C, D>,
) -> Result<WrappedOutput<Groth16WrapperParameters, D>> {
    let mut hash = CircuitBuilder::<DefaultParameters, D>::new();
    let target = hash.add_virtual_proof_with_pis(&data.common);
    let vk = hash.constant_verifier_data::<DefaultParameters>(&data);
    hash.verify_proof::<DefaultParameters>(&target, &vk, &data.common);

    // The input circuit is supplied as raw CircuitData, with no plonky2x IO
    // input targets. Its public inputs occupy the output side of the hash layer.
    let output_bytes = target
        .public_inputs
        .chunks_exact(ByteVariable::nb_elements())
        .map(ByteVariable::from_targets)
        .collect::<Vec<_>>();
    let input_bytes: &[ByteVariable] = &[];
    hash.watch_slice(input_bytes, "input_bytes");
    hash.watch_slice(&output_bytes, "output_bytes");
    let input_hash = hash.curta_sha256(input_bytes);
    let output_hash = hash.curta_sha256(&output_bytes);
    hash.watch(&input_hash, "input_hash");
    hash.watch(&output_hash, "output_hash");
    let input_hash = hash.mask_be_bits(input_hash, 3);
    let output_hash = hash.mask_be_bits(output_hash, 3);
    hash.watch(&input_hash, "input_hash_truncated");
    hash.watch(&output_hash, "output_hash_truncated");
    for (digest, label) in [
        (input_hash, "input_hash_truncated as vars"),
        (output_hash, "output_hash_truncated as vars"),
    ] {
        let bytes = digest
            .as_bytes()
            .iter()
            .map(|byte| byte.to_variable(&mut hash))
            .collect::<Vec<_>>();
        hash.watch_slice(&bytes, label);
    }
    for &pi in &target.public_inputs {
        hash.write(Variable(pi));
    }
    let hash = hash.build();
    let mut witness = PartialWitness::new();
    witness.set_verifier_data_target(&vk, &data.verifier_only)?;
    witness.set_proof_with_pis_target(&target, proof)?;
    let (hash_proof, _) = hash.prove_with_partial_witness(witness);
    hash.data.verify(hash_proof.clone())?;

    let (recursive, recursive_proof) = wrap_layer(
        CircuitBuilder::<DefaultParameters, D>::new(),
        &hash.data,
        &hash_proof,
    )?;
    let mut config = CircuitConfig::standard_recursion_config();
    config.num_routed_wires = 40;
    let mut outer = CircuitBuilder::<Groth16WrapperParameters, D>::new();
    outer.api = PlonkBuilder::new(config);
    let (wrapped, proof) = wrap_layer(outer, &recursive.data, &recursive_proof)?;
    Ok(WrappedOutput {
        proof,
        common_data: wrapped.data.common,
        verifier_data: wrapped.data.verifier_only,
    })
}

fn wrap_layer<P: PlonkParameters<D, Field = F>>(
    mut builder: CircuitBuilder<P, D>,
    data: &CircuitData<F, C, D>,
    proof: &ProofWithPublicInputs<F, C, D>,
) -> Result<(CircuitBuild<P, D>, ProofWithPublicInputs<F, P::Config, D>)> {
    let target = builder.add_virtual_proof_with_pis(&data.common);
    let vk = builder.constant_verifier_data::<DefaultParameters>(data);
    builder.verify_proof::<DefaultParameters>(&target, &vk, &data.common);
    builder.api.register_public_inputs(&target.public_inputs);
    let circuit = builder.build();
    let mut witness = PartialWitness::new();
    witness.set_verifier_data_target(&vk, &data.verifier_only)?;
    witness.set_proof_with_pis_target(&target, proof)?;
    let proof = circuit.data.prove(witness)?;
    circuit.data.verify(proof.clone())?;
    Ok((circuit, proof))
}
