//! Mirrors the hash and degree-standardization layers of plonky2x's wrapper.
//! Its pinned WrappedCircuit::build constructs all three builders with the
//! default config, so configure the final recursive verifier here.
use std::{fs, path::Path};

use anyhow::{ensure, Result};
use plonky2::iop::target::BoolTarget;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder as PlonkBuilder;
use plonky2::plonk::circuit_data::{
    CircuitConfig, CircuitData, VerifierCircuitTarget, VerifierOnlyCircuitData,
};
use plonky2::plonk::proof::{ProofWithPublicInputs, ProofWithPublicInputsTarget};
use plonky2x::backend::circuit::{CircuitBuild, PlonkParameters};
use plonky2x::backend::wrapper::wrap::WrappedOutput;
use plonky2x::frontend::builder::CircuitBuilder;
use plonky2x::frontend::vars::{ByteVariable, CircuitVariable, Variable};
use plonky2x::prelude::DefaultParameters;

use crate::parameters::Groth16WrapperParameters;
use crate::{C, D, F};

#[derive(Debug)]
struct Layer<P: PlonkParameters<D, Field = F>> {
    circuit: CircuitBuild<P, D>,
    proof_target: ProofWithPublicInputsTarget<D>,
    vk_target: VerifierCircuitTarget,
}

impl<P: PlonkParameters<D, Field = F>> Layer<P> {
    fn witness(
        &self,
        proof: &ProofWithPublicInputs<F, C, D>,
        vk: &VerifierOnlyCircuitData<C, D>,
    ) -> Result<PartialWitness<F>> {
        let mut witness = PartialWitness::new();
        witness.set_verifier_data_target(&self.vk_target, vk)?;
        witness.set_proof_with_pis_target(&self.proof_target, proof)?;
        Ok(witness)
    }
}

/// A reusable recursive verifier whose outer public inputs are little-endian u32 words.
#[derive(Debug)]
pub struct PackedWrapper {
    inner_vk: VerifierOnlyCircuitData<C, D>,
    hash: Layer<DefaultParameters>,
    recursive: Layer<DefaultParameters>,
    outer: Layer<Groth16WrapperParameters>,
}

impl PackedWrapper {
    pub fn build(data: CircuitData<F, C, D>) -> Result<Self> {
        ensure!(
            data.common.num_public_inputs > 0 && data.common.num_public_inputs % 64 == 0,
            "expected a nonempty multiple of 64 public input bits"
        );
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
        let hash = Layer {
            circuit: hash.build(),
            proof_target: target,
            vk_target: vk,
        };
        let recursive = build_layer(
            CircuitBuilder::<DefaultParameters, D>::new(),
            &hash.circuit.data,
            false,
        );
        let mut config = CircuitConfig::standard_recursion_config();
        config.num_routed_wires = 40;
        let mut outer = CircuitBuilder::<Groth16WrapperParameters, D>::new();
        outer.api = PlonkBuilder::new(config);
        let outer = build_layer(outer, &recursive.circuit.data, true);
        Ok(Self {
            inner_vk: data.verifier_only,
            hash,
            recursive,
            outer,
        })
    }

    pub fn prove(&self, proof: &ProofWithPublicInputs<F, C, D>) -> Result<PackedOutput> {
        let witness = self.hash.witness(proof, &self.inner_vk)?;
        let (hash_proof, _) = self.hash.circuit.prove_with_partial_witness(witness);
        self.hash.circuit.data.verify(hash_proof.clone())?;
        let witness = self
            .recursive
            .witness(&hash_proof, &self.hash.circuit.data.verifier_only)?;
        let recursive_proof = self.recursive.circuit.data.prove(witness)?;
        self.recursive
            .circuit
            .data
            .verify(recursive_proof.clone())?;
        let witness = self
            .outer
            .witness(&recursive_proof, &self.recursive.circuit.data.verifier_only)?;
        let outer = &self.outer.circuit.data;
        let proof = outer.prove(witness)?;
        outer.verify(proof.clone())?;
        Ok(PackedOutput(WrappedOutput {
            proof,
            common_data: outer.common.clone(),
            verifier_data: outer.verifier_only.clone(),
        }))
    }
}

/// JSON consumed by the Groth16 worker, including its public input encoding.
pub struct PackedOutput(WrappedOutput<Groth16WrapperParameters, D>);

impl PackedOutput {
    pub fn common_json(&self) -> Result<String> {
        let mut common = serde_json::to_value(&self.0.common_data)?;
        common["public_input_encoding"] = "u32_le".into();
        Ok(serde_json::to_string(&common)?)
    }
    pub fn proof_json(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.0.proof)?)
    }
    pub fn verifier_json(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.0.verifier_data)?)
    }
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        fs::create_dir_all(path)?;
        fs::write(path.join("common_circuit_data.json"), self.common_json()?)?;
        fs::write(
            path.join("proof_with_public_inputs.json"),
            self.proof_json()?,
        )?;
        fs::write(
            path.join("verifier_only_circuit_data.json"),
            self.verifier_json()?,
        )?;
        Ok(())
    }
}

fn build_layer<P: PlonkParameters<D, Field = F>>(
    mut builder: CircuitBuilder<P, D>,
    data: &CircuitData<F, C, D>,
    pack_words: bool,
) -> Layer<P> {
    let target = builder.add_virtual_proof_with_pis(&data.common);
    let vk = builder.constant_verifier_data::<DefaultParameters>(data);
    builder.verify_proof::<DefaultParameters>(&target, &vk, &data.common);
    if pack_words {
        for word in target.public_inputs.chunks_exact(32) {
            let bits = word
                .iter()
                .map(|&t| BoolTarget::new_unsafe(t))
                .collect::<Vec<_>>();
            for &bit in &bits {
                builder.api.assert_bool(bit);
            }
            let value = builder.api.le_sum(bits.iter());
            builder.api.register_public_input(value);
        }
    } else {
        builder.api.register_public_inputs(&target.public_inputs);
    }
    Layer {
        circuit: builder.build(),
        proof_target: target,
        vk_target: vk,
    }
}
