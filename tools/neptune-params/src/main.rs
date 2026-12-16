//! Run from the repository root with
//! cargo run --locked --manifest-path tools/neptune-params/Cargo.toml
use blstrs::Scalar as Fr;
use generic_array::typenum::U3;
use neptune::poseidon::{HashMode, Poseidon, PoseidonConstants};
use num_bigint::BigUint;
use serde_json::json;

fn decimal(x: &Fr) -> String {
    BigUint::from_bytes_le(&x.to_bytes_le()).to_string()
}

fn main() {
    let p = PoseidonConstants::<Fr, U3>::new();
    assert_eq!((p.width(), p.full_rounds, p.partial_rounds), (4, 8, 56));
    let dense = |m: &Vec<Vec<Fr>>| {
        m.iter()
            .map(|row| row.iter().map(decimal).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    };
    // Psy multiplies row vectors. Each sparse round stores column 0 then row 0 without its diagonal.
    let sparse: Vec<_> = p
        .sparse_matrixes
        .iter()
        .flat_map(|s| s.w_hat.iter().chain(&s.v_rest))
        .map(decimal)
        .collect();
    assert_eq!(sparse.len(), 392);
    assert_eq!(p.compressed_round_constants.len(), 88);
    let params = json!({
        "C": p.compressed_round_constants.iter().map(decimal).collect::<Vec<_>>(),
        "M": dense(&p.mds_matrices.m),
        "P": dense(&p.pre_sparse_matrix),
        "S": sparse,
    });
    let mut vectors = Vec::new();
    for input in [
        [0u64; 4],
        [0, 1, 2, 3],
        [1; 4],
        [7, 1, 2, 3],
        [0, 0, 123, 456],
    ] {
        let mut state = input.map(Fr::from);
        if input == [1; 4] {
            state = state.map(|x| -x);
        }
        let permute = |mode| {
            let mut sponge = Poseidon::new(&p);
            // Replace the Merkle tag too. Psy supplies the entire initial state.
            sponge.elements.copy_from_slice(&state);
            sponge.hash_in_mode(mode);
            sponge.elements.iter().map(decimal).collect::<Vec<_>>()
        };
        let output = permute(HashMode::Correct);
        assert_eq!(output, permute(HashMode::OptimizedStatic));
        vectors.push((state.map(|x| decimal(&x)), output));
    }
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../poseidon");
    for (name, data) in [
        ("neptune_u3.json", params),
        ("neptune_u3_vectors.json", json!(vectors)),
    ] {
        std::fs::write(
            out.join(name),
            format!("{}\n", serde_json::to_string_pretty(&data).unwrap()),
        )
        .unwrap();
    }
}
