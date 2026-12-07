//! megarpc's node joins a cluster (Agave's test validator's) through a snapshot, as it joins a
//! public cluster and as megarpc's config launches it: gossip from the entrypoint, the snapshot
//! from its known validator, the snapshot's token accounts into the store at startup, then the
//! cluster's later slots; SOL from the node's root bank.

use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::U256;
use megarpc_chain_solana::index;
use megarpc_store::HoldingsStore;
use megarpc_types::{AccountId, AssetId, ChainId};
use solana_keypair::Keypair;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signer::Signer;
use solana_transaction::Transaction;

fn send(rpc: &RpcClient, payer: &Keypair, signers: &[&Keypair], ixs: &[solana_instruction::Instruction]) -> u64 {
    let mut all = vec![payer];
    all.extend_from_slice(signers);
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer.pubkey()), &all, rpc.get_latest_blockhash().unwrap());
    rpc.send_and_confirm_transaction(&tx).unwrap();
    rpc.get_slot().unwrap()
}

fn until(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < timeout, "{what}: not in {timeout:?}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
fn the_node_joins_a_cluster_through_a_snapshot() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn,megarpc_chain_solana=info,solana_geyser_plugin_manager=info")
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir().unwrap();

    // The cluster, with a token before its snapshot.
    let mut genesis = solana_test_validator::TestValidatorGenesis::default();
    genesis.ledger_path(dir.path().join("cluster"));
    let (cluster, payer) = genesis.start();
    let rpc = cluster.get_rpc_client();
    let token = spl_token_interface::id();
    let (mint, alice, alice_account) = (Keypair::new(), Keypair::new(), Keypair::new());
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
    let ix =
        spl_token_interface::instruction::initialize_mint2(&token, &mint.pubkey(), &payer.pubkey(), None, 0).unwrap();
    let init = spl_token_interface::instruction::initialize_account3(
        &token,
        &alice_account.pubkey(),
        &mint.pubkey(),
        &alice.pubkey(),
    )
    .unwrap();
    let mint_to = spl_token_interface::instruction::mint_to(
        &token,
        &mint.pubkey(),
        &alice_account.pubkey(),
        &payer.pubkey(),
        &[],
        500,
    )
    .unwrap();
    let minted = send(
        &rpc,
        &payer,
        &[&mint, &alice_account],
        &[create(&mint, 82), ix, create(&alice_account, 165), init, mint_to],
    );
    until("a snapshot after the mint", Duration::from_secs(300), || {
        rpc.get_highest_snapshot_slot().is_ok_and(|s| s.full > minted)
    });

    // megarpc's node, joining it as megarpc's config launches it.
    let config = format!(
        "chains:\n  - chain_id: {chain}\n    enabled: true\n    bootnodes: [\"{gossip}\"]\n    solana:\n      known_validators: [\"{known}\"]\n      expected_genesis_hash: \"{genesis}\"\n      rpc_port: 21200\n      dynamic_port_range: 21000-21100\n      extra_args: [--no-os-network-limits-test, --allow-private-addr, --no-port-check, --bind-address, 127.0.0.1]\n    execution: {{ datadir: \"{datadir}\", p2p_port: 21300 }}\n",
        chain = ChainId::SOLANA,
        gossip = cluster.gossip(),
        known = cluster.cluster_info().id(),
        genesis = rpc.get_genesis_hash().unwrap(),
        datadir = dir.path().join("node").display(),
    );
    let config = megarpc_config::Config::parse(&config).unwrap();
    let store = Arc::new(HoldingsStore::open(dir.path().join("store"), ChainId::SOLANA, 8, Duration::ZERO).unwrap());
    let launched = megarpc_chain_solana::launch(&config.chains[0], store.clone()).unwrap();
    until("the node started from the cluster's snapshot", Duration::from_secs(300), || {
        launched.backend.health().healthy
    });
    let key = |k: &Keypair| k.pubkey().to_bytes();
    let started_at = store.sync_state().unwrap().unwrap().start_block;
    assert!(started_at > minted, "the store starts at the snapshot's slot {started_at}");
    assert_eq!(index::balance(&store, &key(&alice), &key(&mint)).unwrap(), U256::from(500));
    // SOL, from the node's root bank: the token account's rent.
    let account = AccountId::new(key(&alice_account).to_vec());
    assert_eq!(store.balance(&account, &AssetId::Native).unwrap(), U256::from(rent(165)));

    // A later transfer, which the node replays from the cluster.
    let (bob, bob_account) = (Keypair::new(), Keypair::new());
    let init = spl_token_interface::instruction::initialize_account3(
        &token,
        &bob_account.pubkey(),
        &mint.pubkey(),
        &bob.pubkey(),
    )
    .unwrap();
    let transfer = spl_token_interface::instruction::transfer(
        &token,
        &alice_account.pubkey(),
        &bob_account.pubkey(),
        &alice.pubkey(),
        &[],
        200,
    )
    .unwrap();
    let slot = send(&rpc, &payer, &[&bob_account, &alice], &[create(&bob_account, 165), init, transfer]);
    until("the transfer's slot indexed by the node", Duration::from_secs(300), || {
        let health = launched.backend.health();
        assert!(health.healthy, "{}", health.detail);
        store.sync_state().unwrap().is_some_and(|s| s.last_block >= slot)
    });
    assert_eq!(index::balance(&store, &key(&alice), &key(&mint)).unwrap(), U256::from(300));
    assert_eq!(index::balance(&store, &key(&bob), &key(&mint)).unwrap(), U256::from(200));
    // Holdings as the API reads them: Alice has the token (and no SOL).
    let held = store.holdings(&AccountId::new(key(&alice).to_vec())).unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].amount, U256::from(300));
    launched.shutdown();
    drop(cluster);
}
