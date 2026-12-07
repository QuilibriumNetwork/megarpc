//! Measures the scheme for database shapes: `cargo bench -p megarpc-pir [-- nu1,nu2 ...]`.

use std::time::Instant;

use megarpc_pir::{Database, Params, Query, SecretKey};
use rand::{RngCore, SeedableRng};

fn main() {
    let shapes: Vec<(u32, u32)> = {
        let args: Vec<(u32, u32)> = std::env::args()
            .skip(1)
            .filter_map(|a| {
                let (x, y) = a.split_once(',')?;
                Some((x.parse().ok()?, y.parse().ok()?))
            })
            .collect();
        if args.is_empty() { vec![(6, 4), (7, 5), (7, 6), (8, 5), (8, 6), (9, 5)] } else { args }
    };
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    println!(
        "| nu1 | nu2 | records | DB plaintext | DB in memory | query (registration) | response | query build | answer | decode |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|");
    for (nu1, nu2) in shapes {
        let params = Params::new(nu1, nu2).expect("shape");
        let mut db = Database::new(params);
        let mut record = vec![0u8; params.record_bytes()];
        for i in 0..params.records() {
            rng.fill_bytes(&mut record);
            db.set(i, &record).expect("set");
        }
        let sk = SecretKey::generate(&mut rng);
        let index = params.records() / 3;
        let t = Instant::now();
        let query = Query::new(&params, &sk, index, &mut rng).expect("query");
        let build = t.elapsed();
        // warm up, then the best of three answers
        let _ = db.answer(&query).expect("answer");
        let mut answer = std::time::Duration::MAX;
        let mut response = None;
        for _ in 0..3 {
            let t = Instant::now();
            response = Some(db.answer(&query).expect("answer"));
            answer = answer.min(t.elapsed());
        }
        let response = response.expect("answered");
        let t = Instant::now();
        let (_, margin) = response.decode_with_margin(&sk);
        let decode = t.elapsed();
        let mib = |b: usize| format!("{:.1} MiB", b as f64 / (1 << 20) as f64);
        println!(
            "| {nu1} | {nu2} | {} | {} | {} | {} | {:.1} KiB | {:.0} ms | {:.1} ms | {:.1} ms |  (margin {margin:.3})",
            params.records(),
            mib(params.records() * params.record_bytes()),
            mib(db.memory_bytes()),
            mib(params.query_bytes()),
            params.response_bytes() as f64 / 1024.0,
            build.as_secs_f64() * 1e3,
            answer.as_secs_f64() * 1e3,
            decode.as_secs_f64() * 1e3,
        );
    }
}
