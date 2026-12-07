//! The Taiko node's engine, driven in process as Taiko's driver drives it.
//!
//! A Taiko devnet node (Shasta and Unzen from genesis) runs with megarpc's
//! indexer. The driver's own engine path, taiko-client-rs's
//! `PayloadApplier for Client` (forkchoice with payload attributes,
//! `getPayload`, `newPayload`, forkchoice), inserts blocks built from
//! derivation-style payload attributes: an `anchorV4` transaction signed
//! with the golden-touch key, then a user transfer. Everything goes through
//! the node's in-process JSON-RPC (its authenticated engine API and
//! `taikoAuth_`, its `eth_` and `taiko_`). Each block must become canonical,
//! carry its L1 origin, and be indexed with its native transfer.

use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::BlockNumberOrTag;
use alloy_network::TxSignerSync;
use alloy_primitives::{Address, B256, TxKind, U256, address};
use alloy_provider::Provider;
use alloy_signer_local::PrivateKeySigner;
use megarpc_config::Config;
use megarpc_store::ChainStore;
use megarpc_types::{BlockRef, ChainId};
use protocol::shasta::constants::{calculate_next_block_eip4396_base_fee_for_parent, min_base_fee_for_chain};
use protocol::shasta::{
    AnchorTxConstructor, AnchorV4Input, PayloadAttributesInput, build_payload_attributes_with_id,
    calculate_shasta_mix_hash, encode_extra_data, encode_transactions,
};
use taiko_driver::sync::engine::PayloadApplier;
use taiko_rpc::SubscriptionSource;
use taiko_rpc::client::{Client, ClientConfig};

const DEVNET: u64 = 167001;
const COINBASE: Address = address!("0x00000000000000000000000000000000c0ffee01");
const RECIPIENT: Address = address!("0x00000000000000000000000000000000000beef1");
/// The devnet genesis funds anvil's first key.
const FUNDED_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const SENT: u64 = 1_000_000_000_000_000;

#[tokio::test(flavor = "multi_thread")]
async fn drivers_engine_path_builds_and_indexes_blocks_in_process() -> eyre::Result<()> {
    let dir = tempfile::tempdir()?;
    // The registry knows Taiko's public networks; the devnet is configured as mainnet's
    // family with its own chain id.
    let cfg = Config::parse(&format!(
        "chains:\n  - chain_id: 167000\n    enabled: true\n    execution:\n      datadir: {}\n      discovery: false\n      p2p_port: 0\n\
         storage:\n  pebble:\n    data_dir: {}\n  sqlite:\n    path: {}\n",
        dir.path().join("reth").display(),
        dir.path().join("hot").display(),
        dir.path().join("cold.db").display(),
    ))?;
    let mut chain = cfg.enabled_chains().next().expect("one chain").clone();
    chain.chain_id = ChainId::evm(DEVNET);
    let chain = &chain;
    let store =
        Arc::new(ChainStore::open(ChainId::evm(DEVNET), dir.path().join("hot"), dir.path().join("cold.db"), 8)?);
    let started = megarpc_chain_taiko::start(chain, store.clone(), None).await?;
    let launched = started.launched;

    // Nothing reads L1 on the engine path: an unreachable L1 proves it.
    let client = Client::new(ClientConfig {
        l1_provider_source: SubscriptionSource::Http("http://127.0.0.1:9".parse()?),
        l2_provider: started.rpc.provider(),
        l2_auth_provider: started.auth.provider(),
        inbox_address: Address::ZERO,
    })
    .await
    .map_err(|e| eyre::eyre!("{e}"))?;
    assert_eq!(client.chain_id, DEVNET);

    let anchor = AnchorTxConstructor::new(client.l2_provider.clone(), *client.shasta.anchor.address())
        .await
        .map_err(|e| eyre::eyre!("{e}"))?;
    let sender: PrivateKeySigner = FUNDED_KEY.parse()?;
    let mut parent = client.l2_provider.get_block_by_number(BlockNumberOrTag::Number(0)).await?.expect("genesis");
    let mut grandparent_timestamp = parent.header.timestamp;
    let mut hashes = Vec::new();
    for number in 1..=3u64 {
        let base_fee = calculate_next_block_eip4396_base_fee_for_parent(
            parent.header.number,
            parent.header.gas_limit,
            parent.header.gas_used,
            parent.header.timestamp,
            parent.header.base_fee_per_gas,
            grandparent_timestamp,
            min_base_fee_for_chain(DEVNET),
        )
        .expect("parent has a base fee");
        let anchor_tx = anchor
            .assemble_anchor_v4_tx(
                parent.header.hash,
                AnchorV4Input {
                    anchor_block_number: 100 + number,
                    anchor_block_hash: B256::repeat_byte(number as u8),
                    anchor_state_root: B256::repeat_byte(0x10 + number as u8),
                    l2_height: number,
                    base_fee: U256::from(base_fee),
                },
            )
            .await
            .map_err(|e| eyre::eyre!("{e}"))?;
        let mut transfer = TxEip1559 {
            chain_id: DEVNET,
            nonce: number - 1,
            gas_limit: 21_000,
            max_fee_per_gas: u128::from(base_fee) * 2,
            max_priority_fee_per_gas: 1,
            to: TxKind::Call(RECIPIENT),
            value: U256::from(SENT),
            ..Default::default()
        };
        let signature = sender.sign_transaction_sync(&mut transfer)?;
        let transfer = TxEnvelope::Eip1559(transfer.into_signed(signature));

        let timestamp = parent.header.timestamp + 2;
        let payload = build_payload_attributes_with_id(
            PayloadAttributesInput {
                beneficiary: COINBASE,
                timestamp,
                mix_hash: calculate_shasta_mix_hash(B256::from(parent.header.difficulty.to_be_bytes::<32>()), number),
                gas_limit: parent.header.gas_limit,
                tx_list: Some(encode_transactions(&[anchor_tx, transfer])),
                extra_data: encode_extra_data(75, number),
                base_fee_per_gas: U256::from(base_fee),
                block_number: number,
                l1_block_height: Some(U256::from(100 + number)),
                l1_block_hash: Some(B256::repeat_byte(0xa0 + number as u8)),
                is_forced_inclusion: false,
                signature: [0u8; 65],
                parent_beacon_block_root: None,
                anchor_transaction: None,
            },
            &parent.header.hash,
        );
        let outcome = client.apply_payload(&payload, parent.header.hash, None).await.map_err(|e| eyre::eyre!("{e}"))?;
        assert_eq!(outcome.block_number(), number);
        let block = &outcome.block;
        assert_eq!(block.header.parent_hash, parent.header.hash);
        assert_eq!(block.header.beneficiary, COINBASE);
        assert_eq!(block.header.timestamp, timestamp);
        assert_eq!(block.transactions.len(), 2, "the anchor and the transfer");
        assert!(block.header.difficulty > U256::ZERO, "Unzen blocks carry their zk gas");

        // The engine made it canonical, and recorded its L1 origin.
        let head = client.l2_provider.get_block_number().await?;
        assert_eq!(head, number);
        let origin = client.l1_origin_by_id(U256::from(number)).await.map_err(|e| eyre::eyre!("{e}"))?.expect("origin");
        assert_eq!(origin.l2_block_hash, block.header.hash);
        assert_eq!(origin.l1_block_height, Some(U256::from(100 + number)));
        assert_eq!(origin.build_payload_args_id, payload.l1_origin.build_payload_args_id);

        hashes.push(block.header.hash);
        grandparent_timestamp = parent.header.timestamp;
        parent = client.l2_provider.get_block_by_number(BlockNumberOrTag::Number(number)).await?.expect("block");
    }

    // The indexer saw every block, and the recipient's balance is the node's.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while launched.status.indexed() < 3 {
        assert!(tokio::time::Instant::now() < deadline, "indexed {} of 3 blocks", launched.status.indexed());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let balance = launched.backend.native_balance(RECIPIENT, BlockRef::IndexedHead).await?;
    assert_eq!(balance.balance, U256::from(3 * SENT));
    let (hash, _) = store.hot().block_hash(3)?.expect("block 3 indexed");
    assert_eq!(hash, hashes[2]);

    launched.shutdown().await;
    Ok(())
}
