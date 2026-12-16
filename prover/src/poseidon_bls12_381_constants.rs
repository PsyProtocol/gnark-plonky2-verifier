//! Shared with the Go verifier. Regenerate with tools/neptune-params.
use crate::fr::Fr;
use ff::PrimeField;
use lazy_static::lazy_static;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
struct Parameters {
    c: Vec<String>,
    s: Vec<String>,
    m: Vec<Vec<String>>,
    p: Vec<Vec<String>>,
}

fn scalars(values: &[String], n: usize) -> Vec<Fr> {
    assert_eq!(values.len(), n);
    values
        .iter()
        .map(|s| Fr::from_str_vartime(s).unwrap())
        .collect()
}

fn matrix(rows: &[Vec<String>]) -> Vec<Vec<Fr>> {
    assert_eq!(rows.len(), 4);
    rows.iter().map(|row| scalars(row, 4)).collect()
}

lazy_static! {
    static ref PARAMS: Parameters =
        serde_json::from_str(include_str!("../../poseidon/neptune_u3.json")).unwrap();
    pub static ref C_CONSTANTS: Vec<Fr> = scalars(&PARAMS.c, 88);
    pub static ref S_CONSTANTS: Vec<Fr> = scalars(&PARAMS.s, 392);
    pub static ref M_MATRIX: Vec<Vec<Fr>> = matrix(&PARAMS.m);
    pub static ref P_MATRIX: Vec<Vec<Fr>> = matrix(&PARAMS.p);
}

#[test]
fn neptune_u3_permutation() {
    let vectors: Vec<[[String; 4]; 2]> =
        serde_json::from_str(include_str!("../../poseidon/neptune_u3_vectors.json")).unwrap();
    assert_eq!(vectors.len(), 5);
    for [input, expected] in vectors {
        let mut state = input.map(|s| Fr::from_str_vartime(&s).unwrap());
        crate::poseidon_bls12_381::permution(&mut state);
        assert_eq!(state, expected.map(|s| Fr::from_str_vartime(&s).unwrap()));
    }
}
