//! Measures spend proofs: `cargo bench -p megarpc-pq-token`.

use std::time::{Duration, Instant};

use megarpc_pq_token::{PROOF_PARAMETERS, Secret, Tree, prove, verify};

fn main() {
    let secrets: Vec<Secret> = (0..64u8).map(|i| Secret::from_randomness([i; 32])).collect();
    let tree = Tree::from_leaves(secrets.iter().map(Secret::leaf)).expect("tree");
    let root = tree.root();
    let path = tree.path(17).expect("path");
    let mut prove_best = Duration::MAX;
    let mut verify_best = Duration::MAX;
    let mut size = 0;
    for round in 0..5u8 {
        let t = Instant::now();
        let spend = prove(&secrets[17], &path, &root, [round.wrapping_add(100); 32]).expect("prove");
        prove_best = prove_best.min(t.elapsed());
        let t = Instant::now();
        verify(&spend).expect("verify");
        verify_best = verify_best.min(t.elapsed());
        size = postcard::to_allocvec(&spend).expect("encode").len();
    }
    let p = PROOF_PARAMETERS;
    let conjectured = p3_uni_stark::ConjecturedSecurity::compute_ldt_only(
        p.fri_log_blowup,
        p.fri_queries,
        p.query_pow_bits,
        124, // Poseidon2 digests of 8 KoalaBear elements: about 248 bits, so 124-bit collisions
        p.challenge_field_bits,
    );
    println!(
        "| trace rows | FRI queries | blowup | query PoW | spend size | prove | verify | conjectured security (LDT) |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    println!(
        "| {} | {} | {} | {} bits | {:.1} KiB | {:.1} ms | {:.2} ms | {} bits |",
        p.trace_rows,
        p.fri_queries,
        1 << p.fri_log_blowup,
        p.query_pow_bits,
        size as f64 / 1024.0,
        prove_best.as_secs_f64() * 1e3,
        verify_best.as_secs_f64() * 1e3,
        conjectured.security_bits,
    );
}
