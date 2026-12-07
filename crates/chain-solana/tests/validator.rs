//! megarpc's plugin on Agave's test validator: a real validator in process, with SPL Token in
//! its genesis, and token transactions sent to it. The store follows each rooted slot.

use std::sync::Arc;
use std::time::{Duration, Instant};

use megarpc_chain_solana::index;
use megarpc_chain_solana::plugin::{Indexer, Progress};
use megarpc_index::{HoldingsConfig, HoldingsPipeline};
use megarpc_store::HoldingsStore;
use megarpc_types::{AssetInfo, ChainId};
use solana_keypair::Keypair;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signer::Signer;
use solana_transaction::Transaction;

fn send(rpc: &RpcClient, payer: &Keypair, signers: &[&Keypair], ixs: &[solana_instruction::Instruction]) -> u64 {
    let blockhash = rpc.get_latest_blockhash().unwrap();
    let mut all = vec![payer];
    all.extend_from_slice(signers);
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &all, blockhash);
    rpc.send_and_confirm_transaction(&tx).unwrap();
    rpc.get_slot().unwrap()
}

fn wait_for(progress: &Progress, slot: u64) {
    let started = Instant::now();
    while progress.rooted.load(std::sync::atomic::Ordering::Relaxed) < slot {
        assert!(started.elapsed() < Duration::from_secs(180), "slot {slot} wasn't rooted in time");
        if let Some(why) = progress.failed.lock().unwrap().clone() {
            panic!("the index stopped: {why}");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn token_transfers_reach_the_store_once_rooted() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,megarpc_chain_solana=info,solana_geyser_plugin_manager=info")
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(HoldingsStore::open(dir.path().join("store"), ChainId::SOLANA, 8, Duration::ZERO).unwrap());
    let pipeline = HoldingsPipeline::new(HoldingsConfig::new(ChainId::SOLANA), store.clone());
    let progress = Arc::new(Progress::default());
    let indexer = Indexer::new(store.clone(), pipeline, progress.clone()).unwrap();
    solana_geyser_plugin_manager::geyser_plugin_manager::register_in_process_plugin(Box::new(indexer));

    let mut genesis = solana_test_validator::TestValidatorGenesis::default();
    genesis.ledger_path(dir.path().join("ledger"));
    // A Geyser service, with no plugins from files: it takes the in-process one.
    genesis.geyser_plugin_config_files = Some(Vec::new());
    let (validator, payer) = genesis.start();
    let rpc = validator.get_rpc_client();

    let token = spl_token_interface::id();
    let (mint, alice, bob) = (Keypair::new(), Keypair::new(), Keypair::new());
    let (alice_account, bob_account) = (Keypair::new(), Keypair::new());
    let rent = |len: usize| rpc.get_minimum_balance_for_rent_exemption(len).unwrap();
    let create = |account: &Keypair, len: usize| {
        solana_system_interface::instruction::create_account(
            &payer.pubkey(),
            &account.pubkey(),
            rent(len),
            len as u64,
            &token,
        )
    };
    send(
        &rpc,
        &payer,
        &[&mint],
        &[
            create(&mint, 82),
            spl_token_interface::instruction::initialize_mint2(&token, &mint.pubkey(), &payer.pubkey(), None, 2)
                .unwrap(),
        ],
    );
    send(
        &rpc,
        &payer,
        &[&alice_account, &bob_account],
        &[
            create(&alice_account, 165),
            spl_token_interface::instruction::initialize_account3(
                &token,
                &alice_account.pubkey(),
                &mint.pubkey(),
                &alice.pubkey(),
            )
            .unwrap(),
            create(&bob_account, 165),
            spl_token_interface::instruction::initialize_account3(
                &token,
                &bob_account.pubkey(),
                &mint.pubkey(),
                &bob.pubkey(),
            )
            .unwrap(),
        ],
    );
    send(
        &rpc,
        &payer,
        &[],
        &[spl_token_interface::instruction::mint_to(
            &token,
            &mint.pubkey(),
            &alice_account.pubkey(),
            &payer.pubkey(),
            &[],
            10_000,
        )
        .unwrap()],
    );
    let slot = send(
        &rpc,
        &payer,
        &[&alice],
        &[spl_token_interface::instruction::transfer(
            &token,
            &alice_account.pubkey(),
            &bob_account.pubkey(),
            &alice.pubkey(),
            &[],
            3_000,
        )
        .unwrap()],
    );
    wait_for(&progress, slot);
    let key = |k: &Keypair| k.pubkey().to_bytes();
    assert_eq!(index::balance(&store, &key(&alice), &key(&mint)).unwrap(), alloy_primitives::U256::from(7_000));
    assert_eq!(index::balance(&store, &key(&bob), &key(&mint)).unwrap(), alloy_primitives::U256::from(3_000));
    assert_eq!(
        index::asset_info(&store, &key(&mint)).unwrap(),
        Some(AssetInfo { name: String::new(), symbol: String::new(), decimals: 2 })
    );

    // Bob sends it all back and closes his account.
    let slot = send(
        &rpc,
        &payer,
        &[&bob],
        &[
            spl_token_interface::instruction::transfer(
                &token,
                &bob_account.pubkey(),
                &alice_account.pubkey(),
                &bob.pubkey(),
                &[],
                3_000,
            )
            .unwrap(),
            spl_token_interface::instruction::close_account(
                &token,
                &bob_account.pubkey(),
                &bob.pubkey(),
                &bob.pubkey(),
                &[],
            )
            .unwrap(),
        ],
    );
    wait_for(&progress, slot);
    assert_eq!(index::balance(&store, &key(&alice), &key(&mint)).unwrap(), alloy_primitives::U256::from(10_000));
    assert!(index::holdings(&store, &key(&bob)).unwrap().is_empty());
    // Every rooted slot is a block of the store's, in order.
    let head = store.sync_state().unwrap().unwrap();
    assert!(head.last_block >= slot);
    drop(validator);
}
