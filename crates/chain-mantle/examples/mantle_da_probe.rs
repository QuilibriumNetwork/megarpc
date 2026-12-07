//! Asks the published sources of Mantle's batches before its blob era for real batches, with
//! [`megarpc_chain_mantle::da`]'s clients, and prints each answer.
//!
//! ```sh
//! cargo run -p megarpc-chain-mantle --example mantle_da_probe
//! ```
//!
//! The sources asked are the ones Mantle's and EigenDA's own configurations name: Mantle's DA
//! indexer (`da-indexer-api.mantle.xyz:443`, mantle-xyz/networks' v1 node, and its Sepolia
//! counterpart) and EigenDA's V1 disperser (`disperser.eigenda.xyz:443`). The batches are real:
//! mainnet's last Mantle DA store (55,296, confirmed in L1 block 22,079,283), mainnet's first
//! EigenDA calldata batch (L1 22,079,377) and Mantle Sepolia's EigenDA reference in L1 6,349,083.

use alloy_primitives::{B256, Bytes, hex};
use kona_protocol::mantle_da::{CalldataFrame, decode_calldata_frame};
use megarpc_chain_mantle::da::MantleDa;
use megarpc_config::MantleDaConfig;

/// Mantle Sepolia's EigenDA reference (L1 6,349,083's batch, after its `0xed` byte).
const SEPOLIA_REFERENCE: &str = "12f2010a20721977d8689a2bb3f76b18660575632f5c507d9251ca652e26d9bb24f28bc4d510ca1b18e0a3782202000128a3fd03a206bd01383439616536396137316261373361333539656430383233383565303236346439643165316332633534383435393133393632643531323633306435366438312d33313337333233313335333433343337333733393332333933323335333633313332333433353266333032663333333332663331326633333333326665336230633434323938666331633134396166626634633839393666623932343237616534316534363439623933346361343935393931623738353262383535";
/// Mainnet's first EigenDA calldata batch (L1 22,079,377).
const MAINNET_BATCH: &str = "0xd73f1ac238f853420f77450c758d7dc5645fbeeec1ed77871eb947514d28b877";

fn show(what: &str, answer: Result<Option<Bytes>, String>) {
    match answer {
        Ok(Some(data)) => println!("{what}: {} bytes", data.len()),
        Ok(None) => println!("{what}: nothing (skipped or not asked)"),
        Err(e) => println!("{what}: unavailable: {e}"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> eyre::Result<()> {
    for (chain, indexer) in [
        ("mainnet", "https://da-indexer-api.mantle.xyz:443"),
        ("Sepolia", "https://da-indexer-api.sepolia.mantle.xyz:443"),
    ] {
        let config = MantleDaConfig { indexer: Some(indexer.into()), ..Default::default() };
        let retriever = MantleDa::from_config(&config)?.expect("a source");
        show(&format!("{chain} indexer {indexer}, Mantle DA store 55,296"), retriever.data_store(55_296).await);
        let batch: B256 = MAINNET_BATCH.parse()?;
        show(&format!("{chain} indexer {indexer}, EigenDA batch {batch}"), retriever.indexed_batch(batch).await);
    }

    let config =
        MantleDaConfig { eigenda_disperser: Some("https://disperser.eigenda.xyz:443".into()), ..Default::default() };
    let retriever = MantleDa::from_config(&config)?.expect("a source");
    let CalldataFrame::FrameRef(reference) = decode_calldata_frame(&hex::decode(SEPOLIA_REFERENCE)?)? else {
        eyre::bail!("not a reference");
    };
    show(
        "EigenDA V1 disperser disperser.eigenda.xyz:443, Mantle Sepolia's blob 721977d8…:3530",
        retriever.eigenda_blob(&reference).await.map(Some),
    );
    Ok(())
}
