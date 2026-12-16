use plonky2::field::goldilocks_field::GoldilocksField;
use plonky2x::backend::circuit::PlonkParameters;
use serde::Deserialize;
use serde::Serialize;
use starkyx::math::goldilocks::cubic::GoldilocksCubicParameters;
use starkyx::plonky2::stark::config::CurtaPoseidonGoldilocksConfig;

use crate::plonky2_config::PoseidonBN254GoldilocksConfig;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bn254WrapperParameters;

impl PlonkParameters<2> for Bn254WrapperParameters {
    type Field = GoldilocksField;

    type CubicParams = GoldilocksCubicParameters;

    type Config = PoseidonBN254GoldilocksConfig;

    type CurtaConfig = CurtaPoseidonGoldilocksConfig;
}


pub trait OuterParameters: PlonkParameters<2, Field = GoldilocksField> {
    const TRANSCRIPT: &'static str;
}

impl OuterParameters for Bn254WrapperParameters {
    const TRANSCRIPT: &'static str = "bn254_poseidon_v1";
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bls381WrapperParameters;

impl PlonkParameters<2> for Bls381WrapperParameters {
    type Field = GoldilocksField;

    type CubicParams = GoldilocksCubicParameters;

    type Config = crate::plonky2_config::PoseidonBLS12381GoldilocksConfig;

    type CurtaConfig = CurtaPoseidonGoldilocksConfig;
}

impl OuterParameters for Bls381WrapperParameters {
    const TRANSCRIPT: &'static str = "bls12_381_poseidon_v1";
}
