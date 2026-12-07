//! A full-size bucket on disk: building it, answering from it, updating a record in it.
//! `cargo bench -p megarpc-private`

use std::time::Instant;

use megarpc_private::table::{LayoutSpec, TableBuilder, UpdateReport};
use megarpc_private_proto::pir::{Query, SecretKey};
use megarpc_private_proto::signed::{Context, Signer};
use megarpc_private_proto::tables::{DIGEST_ARITY, TableKind, keccak};
use rand::SeedableRng;

fn main() {
    let dir = tempfile::tempdir().expect("tempdir");
    // one bucket at the default budget (2^13 bins), filled as a fresh layout fills it
    let accounts = 150_000u32;
    let work = dir.path().join("build");
    let mut builder = TableBuilder::create(&work, dir.path(), TableKind::Accounts, 1).expect("builder");
    for i in 0..accounts {
        builder.push(keccak(&i.to_be_bytes()), &[7u8; 20]).expect("push");
    }
    let t = Instant::now();
    let spec = LayoutSpec { epoch: 1, max_bins_log2: 13, growth: 1, stash_bytes: 4096, block: (1, [0; 32]) };
    let table = builder.finish(&spec, &[], &|| false).expect("build").expect("not stopped");
    TableBuilder::discard(&work);
    let signer = Signer::from_seed(&[1; 32]);
    let sign = |root: &_| Ok(signer.sign(Context::TableRoot, root)?);
    table.update(|_| Ok(UpdateReport::default()), sign, &[]).expect("seal");
    let build = t.elapsed();
    let params = table.params();
    let pir = params.pir_params().expect("params");
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let key = keccak(&77u32.to_be_bytes());
    let at = params.locate(&key).expect("locate");
    let sk = SecretKey::generate(&mut rng);
    let query = Query::new(&pir, &sk, at.bin, &mut rng).expect("query");
    let digest =
        Query::new(&params.digest_params().expect("digest"), &sk, at.bin / DIGEST_ARITY, &mut rng).expect("query");
    let mut best = std::time::Duration::MAX;
    for _ in 0..4 {
        let t = Instant::now();
        table.answer(at.bucket, at.generation, &query, &digest).expect("answer");
        best = best.min(t.elapsed());
    }
    let t = Instant::now();
    let updates = 200u32;
    table
        .update(
            |t| {
                for i in 0..updates {
                    t.upsert(keccak(&i.to_be_bytes()), Some(vec![9u8; 20]))?;
                }
                Ok(UpdateReport::default())
            },
            sign,
            &[],
        )
        .expect("update");
    let update = t.elapsed() / updates;
    println!(
        "| buckets | bins per bucket | accounts | file per bucket | build | answer with its proof (from the page cache) | update one record |"
    );
    println!("|---|---|---|---|---|---|---|");
    println!(
        "| {} | {} | {accounts} | {:.0} MiB | {:.1} s | {:.1} ms | {:.2} ms |",
        table.shape().buckets,
        pir.records(),
        table.shape().bucket_bytes() as f64 / (1 << 20) as f64,
        build.as_secs_f64(),
        best.as_secs_f64() * 1e3,
        update.as_secs_f64() * 1e3,
    );
}
