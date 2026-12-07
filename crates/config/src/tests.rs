use std::time::Duration;

use super::*;

#[test]
fn go_config_files_load() {
    // The shape of the Go version's configs/example.yaml.
    let cfg = Config::parse(
        r#"
chains:
  - chain_id: 1
    enabled: true
    snap_sync: false
    adapter: ethereum
  - chain_id: 42161
    enabled: true
    rpc_url: "https://arb1.arbitrum.io/rpc"
    sequencer_feed: "wss://arb1.arbitrum.io/feed"
storage:
  pebble:
    data_dir: ./data/pebble
    cache_size_mb: 256
  sqlite:
    path: ./data/megarpc.db
api:
  grpc: { enabled: true, address: ":9090" }
  rest: { enabled: true, address: ":8080" }
  jsonrpc: { enabled: true, address: ":8545" }
  graphql: { enabled: true, address: ":8547" }
metadata:
  enabled: true
  workers: 4
  queue_size: 10000
  retry_interval: 30s
  max_retries: 3
  ipfs_gateway: "https://ipfs.io/ipfs/"
  http_timeout: 10s
log:
  level: info
  format: json
"#,
    )
    .unwrap();

    assert_eq!(cfg.chains.len(), 2);
    let eth = &cfg.chains[0];
    assert_eq!(eth.name, "Ethereum");
    assert_eq!(eth.rpc_url, "https://eth.llamarpc.com");
    assert_eq!(eth.finality_depth(), 64);
    assert_eq!(eth.poll_interval(), Duration::from_secs(12));
    assert_eq!(eth.family, Some(Family::Ethereum));

    let arb = &cfg.chains[1];
    assert_eq!(arb.rpc_endpoints.len(), 3, "registry rpc_endpoints fill in");
    assert_eq!(arb.poll_interval(), Duration::from_millis(250));

    assert_eq!(cfg.ignored_keys(), vec!["chains[1].adapter", "chains[1].snap_sync", "chains[42161].sequencer_feed"]);
    assert_eq!(cfg.metadata.retry_interval, Duration::from_secs(30));
    assert_eq!(cfg.api.grpc.socket_addr(), "0.0.0.0:9090");
}

#[test]
fn defaults_enable_every_known_chain() {
    let cfg = Config::parse("log: { level: debug }").unwrap();
    assert_eq!(cfg.chains.len(), registry::REGISTRY.len());
    assert!(cfg.chains.iter().all(|c| c.enabled && c.family.is_some()));
    assert_eq!(cfg.log.level, "debug");
    assert_eq!(cfg.log.format, "json", "unset nested keys keep their defaults");
    assert_eq!(cfg.storage.sqlite.path, PathBuf::from("./data/megarpc.db"));
}

#[test]
fn a_chains_list_replaces_the_defaults() {
    let cfg = Config::parse("chains:\n  - chain_id: 10\n").unwrap();
    assert_eq!(cfg.chains.len(), 1);
    assert!(!cfg.chains[0].enabled, "a listed chain is disabled unless enabled: true");
    assert_eq!(cfg.enabled_chains().count(), 0);
}

#[test]
fn explicit_values_beat_the_registry() {
    let cfg = Config::parse(
        "chains:\n  - chain_id: 10\n    enabled: true\n    finality_depth: 0\n    poll_interval: 750ms\n    rpc_url: http://op\n",
    )
    .unwrap();
    let op = &cfg.chains[0];
    assert_eq!(op.finality_depth(), 0);
    assert_eq!(op.poll_interval(), Duration::from_millis(750));
    assert_eq!(op.rpc_url, "http://op");
}

#[test]
fn unknown_keys_and_chains_are_rejected() {
    assert!(Config::parse("chains:\n  - chain_id: 1\n    enabeld: true\n").is_err());
    assert!(Config::parse("storage: { pebble: { data_dri: x } }").is_err());
    let err = Config::parse("chains:\n  - chain_id: 31337\n    enabled: true\n").unwrap_err();
    assert!(err.to_string().contains("not a known chain"), "{err}");
    // An unknown chain that isn't enabled is harmless.
    assert!(Config::parse("chains:\n  - chain_id: 31337\n").is_ok());
}

#[test]
fn execution_settings_are_validated() {
    let parse =
        |exec: &str| Config::parse(&format!("chains:\n  - chain_id: 1\n    enabled: true\n    execution:\n{exec}"));

    let cfg = parse(
        "      datadir: /data/eth\n      era: { enabled: true }\n      head: { source: helios, beacon_rpcs: [\"https://beacon\"], fallback: rpc_follow, rpcs: [\"https://rpc\"] }\n",
    )
    .unwrap();
    let exec = cfg.chains[0].execution.as_ref().unwrap();
    assert_eq!(exec.mode, ExecutionMode::Archive);
    assert!(exec.era.enabled);
    assert_eq!(exec.head.source, HeadSourceKind::Helios);
    assert_eq!(exec.head.fallback, Some(HeadSourceKind::RpcFollow));

    assert!(parse("      datadir: /data/eth\n      head: { source: dev }\n").is_ok());
    let err = parse("      datadir: /data/eth\n      head: { source: helios }\n").unwrap_err();
    assert!(err.to_string().contains("needs endpoints"), "{err}");
    let err = parse("      datadir: /data/eth\n      head: { source: dev, fallback: rpc_follow }\n").unwrap_err();
    assert!(err.to_string().contains("fallback"), "{err}");
    let err = parse("      datadir: /data/eth\n      l1: { beacon: http://b }\n").unwrap_err();
    assert!(err.to_string().contains("execution.l1"), "{err}");
    assert!(parse("      mode: full\n").is_err(), "datadir is required");
}

#[test]
fn embedded_nodes_need_their_own_datadirs_and_ports() {
    let two = |a: &str, b: &str| {
        Config::parse(&format!(
            "chains:\n  - chain_id: 1\n    enabled: true\n    execution: {{ head: {{ source: dev }}, {a} }}\n  \
             - chain_id: 100\n    enabled: true\n    execution: {{ head: {{ source: dev }}, {b} }}\n"
        ))
    };
    assert!(two("datadir: /a, p2p_port: 30303", "datadir: /b, p2p_port: 30305").is_ok());
    let err = two("datadir: /a, p2p_port: 1", "datadir: /a, p2p_port: 3").unwrap_err();
    assert!(err.to_string().contains("datadir"), "{err}");
    // Both on reth's default port.
    let err = two("datadir: /a", "datadir: /b").unwrap_err();
    assert!(err.to_string().contains("p2p_port"), "{err}");
    // discv5 takes the port after a node's devp2p port.
    let err = two("datadir: /a, p2p_port: 30303", "datadir: /b, p2p_port: 30304").unwrap_err();
    assert!(err.to_string().contains("p2p_port"), "{err}");
    let err = two(
        "datadir: /a, p2p_port: 1, rpc: { http: \"127.0.0.1:8545\" }",
        "datadir: /b, p2p_port: 3, rpc: { http: \"127.0.0.1:8545\" }",
    )
    .unwrap_err();
    assert!(err.to_string().contains("rpc.http"), "{err}");
}

#[test]
fn per_chain_storage_paths() {
    let storage = StorageConfig::default();
    assert_eq!(storage.sqlite.chain_path(ChainId::ETHEREUM), PathBuf::from("./data/megarpc-1.db"));
    assert_eq!(storage.pebble.chain_dir(ChainId::BASE), PathBuf::from("./data/pebble/8453"));
}

#[test]
fn load_reads_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "chains:\n  - chain_id: 8453\n    enabled: true\n").unwrap();
    let cfg = Config::load(&path).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Base));
    assert!(Config::load(dir.path().join("missing.yaml")).is_err());
}

#[test]
fn every_example_config_loads() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs");
    let mut loaded = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "yaml") {
            Config::load(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            loaded += 1;
        }
    }
    assert!(loaded >= 4, "found {loaded} configs in {}", dir.display());
}

#[test]
fn only_chains_that_start_from_a_state_take_a_state_dump() {
    let config = |chain: u64| {
        format!(
            "chains:\n  - chain_id: {chain}\n    execution:\n      datadir: /tmp/x\n      head: {{ source: dev }}\n      state_dump: /tmp/state.jsonl\n"
        )
    };
    let op = Config::parse(&config(10)).unwrap();
    assert!(op.chains[0].execution.as_ref().unwrap().state_dump.is_some());
    assert!(Config::parse(&config(42161)).is_ok());
    assert!(Config::parse(&config(42220)).is_ok());
    let err = Config::parse(&config(1)).unwrap_err().to_string();
    assert!(err.contains("state_dump"), "{err}");
    // (Celo Sepolia started from an L2 genesis)
    assert!(Config::parse(&config(11142220)).is_err());
}

#[test]
fn only_chains_that_start_from_a_state_import_legacy_history() {
    let config = |chain: u64, rpcs: &str| {
        format!(
            "chains:\n  - chain_id: {chain}\n    execution:\n      datadir: /tmp/x\n      head: {{ source: dev }}\n      legacy: {{ rpcs: [{rpcs}] }}\n"
        )
    };
    let op = Config::parse(&config(10, "\"https://archive\"")).unwrap();
    let legacy = op.chains[0].execution.as_ref().unwrap().legacy.as_ref().unwrap();
    assert_eq!((legacy.batch, legacy.concurrency), (25, 4));
    assert!(Config::parse(&config(42161, "\"https://archive\"")).is_ok());
    assert!(Config::parse(&config(42220, "\"https://archive\"")).is_ok());
    let err = Config::parse(&config(1, "\"https://archive\"")).unwrap_err().to_string();
    assert!(err.contains("execution.legacy"), "{err}");
    let err = Config::parse(&config(10, "")).unwrap_err().to_string();
    assert!(err.contains("needs rpcs or a freezer"), "{err}");
}

#[test]
fn non_evm_chains_are_configured_by_caip2_id() {
    let cfg = Config::parse(
        "chains:\n  - chain_id: kaspa:mainnet\n    enabled: true\n  - chain_id: \"bip122:000000000019d6689c085ae165831e93\"\n    enabled: true\n  - chain_id: eip155:10\n    enabled: true\n",
    )
    .unwrap();
    let ids: Vec<_> = cfg.chains.iter().map(|c| c.chain_id).collect();
    assert_eq!(ids, [ChainId::KASPA, ChainId::BITCOIN, ChainId::OPTIMISM]);
    assert_eq!(cfg.chains[0].family, Some(Family::Kaspa));
    assert_eq!(cfg.chains[1].name, "Bitcoin");
    assert!(!Family::Bitcoin.is_evm() && Family::OpStack.is_evm());
    assert!(cfg.chains[0].evm_chain_id().is_err());
    assert_eq!(cfg.chains[2].evm_chain_id().unwrap(), 10);
    assert_eq!(cfg.storage.pebble.chain_dir(ChainId::KASPA), std::path::Path::new("./data/pebble/kaspa-mainnet"));
    assert_eq!(cfg.storage.pebble.chain_dir(ChainId::ETHEREUM), std::path::Path::new("./data/pebble/1"));

    assert_eq!(cfg.chains[0].activity_window(), Duration::from_secs(30 * 86_400));

    // Activity windows are the non-EVM chains', and Solana keeps none.
    let window = |chain: &str, window: &str| {
        Config::parse(&format!("chains:\n  - chain_id: {chain}\n    enabled: true\n    activity_window: {window}\n"))
    };
    assert_eq!(window("kaspa:mainnet", "7d").unwrap().chains[0].activity_window(), Duration::from_secs(7 * 86_400));
    assert!(window("1", "7d").unwrap_err().to_string().contains("full history"));
    assert!(window("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "1d").is_err());
    assert_eq!(
        window("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "0s").unwrap().chains[0].activity_window(),
        Duration::ZERO
    );

    // Known, but not on by default; and a namespace megarpc doesn't run is refused.
    assert!(Config::default().chains.iter().all(|c| c.chain_id.is_evm()));
    let err = Config::parse("chains:\n  - chain_id: cosmos:cosmoshub-4\n    enabled: true\n").unwrap_err().to_string();
    assert!(err.contains("unknown namespace"), "{err}");
}

#[test]
fn non_evm_nodes_take_only_what_they_use() {
    let cfg = |extra: &str| {
        Config::parse(&format!(
            "chains:\n  - chain_id: kaspa:mainnet\n    enabled: true\n    bootnodes: [\"203.0.113.7:16111\"]\n    execution:\n      datadir: /tmp/kaspa\n      p2p_port: 16111\n{extra}"
        ))
    };
    let ok = cfg("").unwrap();
    assert_eq!(ok.chains[0].execution.as_ref().unwrap().p2p_port, Some(16111));
    for extra in [
        "      head: { source: rpc_follow, rpcs: [\"http://x\"] }\n",
        "      era: { enabled: true }\n",
        "      l1: { chain_id: 1 }\n",
    ] {
        let e = cfg(extra).unwrap_err().to_string();
        assert!(e.contains("follows its own consensus"), "{extra}: {e}");
    }
}

#[test]
fn kaspa_chains_follow_kcc20_unless_told_not_to() {
    let parse =
        |extra: &str| Config::parse(&format!("chains:\n  - chain_id: kaspa:mainnet\n    enabled: true\n{extra}"));
    let cfg = parse("").unwrap();
    assert!(cfg.chains[0].kcc20_enabled());
    let off = parse("    kcc20: { enabled: false }\n").unwrap();
    assert!(!off.chains[0].kcc20_enabled());
    let own = parse("    kcc20: { api: \"https://archive.example\" }\n").unwrap();
    assert_eq!(own.chains[0].kcc20.as_ref().and_then(|k| k.api.as_deref()), Some("https://archive.example"));
    assert!(parse("    kcc20: { seed: x }\n").is_err());
    let err = Config::parse("chains:\n  - chain_id: 1\n    enabled: true\n    kcc20: {}\n").unwrap_err();
    assert!(err.to_string().contains("only Kaspa chains have KCC-20"), "{err}");
}

#[test]
fn a_kaspa_node_takes_its_networks_port_only() {
    // Kaspa's default port beside Ethereum's 30303 and discv5's 30304: no clash.
    let cfg = Config::parse(
        "chains:\n  - chain_id: 1\n    enabled: true\n    execution: { datadir: /tmp/eth, head: { source: dev } }\n  - chain_id: kaspa:mainnet\n    enabled: true\n    execution: { datadir: /tmp/kaspa }\n",
    );
    assert!(cfg.is_ok(), "{cfg:?}");
    let clash = Config::parse(
        "chains:\n  - chain_id: 1\n    enabled: true\n    execution: { datadir: /tmp/eth, head: { source: dev }, p2p_port: 16110 }\n  - chain_id: kaspa:mainnet\n    enabled: true\n    execution: { datadir: /tmp/kaspa }\n",
    );
    assert!(clash.unwrap_err().to_string().contains("p2p_port"));
}

#[test]
fn a_bitcoin_node_has_its_own_section_and_listens_on_its_networks_port() {
    let btc = "\"bip122:000000000019d6689c085ae165831e93\"";
    let cfg = Config::parse(&format!(
        "chains:\n  - chain_id: {btc}\n    enabled: true\n    bitcoin: {{ prune_mb: 2000, dbcache_mb: 4096 }}\n    execution: {{ datadir: /tmp/btc }}\n"
    ))
    .unwrap();
    let section = cfg.chains[0].bitcoin.clone().unwrap();
    assert_eq!((section.prune_mb(), section.dbcache_mb(), section.max_peers()), (2000, 4096, 10));
    assert_eq!(BitcoinSection::default().prune_mb(), 550, "Core's minimum");
    let err = |extra: &str, chain: &str| {
        Config::parse(&format!("chains:\n  - chain_id: {chain}\n    enabled: true\n{extra}")).unwrap_err().to_string()
    };
    assert!(err("    bitcoin: { prune_mb: 100 }\n", btc).contains("550"));
    // BRC-20 reads inscriptions: on with them by default, off without them, refused on its own.
    assert!(section.brc20() && section.ordinals());
    assert!(!BitcoinSection { ordinals: Some(false), ..Default::default() }.brc20());
    assert!(err("    bitcoin: { ordinals: false, brc20: true }\n", btc).contains("needs bitcoin.ordinals"));
    assert!(err("    bitcoin: {}\n", "kaspa:mainnet").contains("only Bitcoin chains"));
    // Listening, as Core does, on the network's port unless p2p_port says otherwise.
    assert!(section.listen());
    assert_eq!(section.max_inbound(), 115);
    assert_eq!(BitcoinSection::default_port(ChainId::BITCOIN), 8333);
    assert_eq!(BitcoinSection::default_port(ChainId::BITCOIN_SIGNET), 38333);
    let moved = Config::parse(&format!(
        "chains:\n  - chain_id: {btc}\n    enabled: true\n    execution: {{ datadir: /tmp/btc, p2p_port: 8334 }}\n"
    ));
    assert!(moved.is_ok(), "{moved:?}");
    assert!(
        err("    bitcoin: { listen: false }\n    execution: { datadir: /tmp/btc, p2p_port: 8333 }\n", btc)
            .contains("listen is off")
    );
    assert!(err("    bitcoin: { max_inbound: 0 }\n", btc).contains("max_inbound"));
    // Its port clashes with another node's, unless it doesn't listen.
    let two = |btc_extra: &str| {
        Config::parse(&format!(
            "chains:\n  - chain_id: {btc}\n    enabled: true\n{btc_extra}    execution: {{ datadir: /tmp/btc }}\n  - chain_id: 1\n    enabled: true\n    execution: {{ datadir: /tmp/eth, head: {{ source: dev }}, p2p_port: 8333 }}\n"
        ))
    };
    assert!(two("").unwrap_err().to_string().contains("p2p_port"));
    assert!(two("    bitcoin: { listen: false }\n").is_ok());
    let both = Config::parse(&format!(
        "chains:\n  - chain_id: {btc}\n    enabled: true\n    execution: {{ datadir: /tmp/btc }}\n  - chain_id: kaspa:mainnet\n    enabled: true\n    execution: {{ datadir: /tmp/kaspa }}\n"
    ));
    assert!(both.is_ok(), "{both:?}");
}

#[test]
fn a_bittensor_node_syncs_fully_unless_told_to_warp() {
    let tao = "\"polkadot:2f0555cc76fc2840a25a6ea3b9637146\"";
    let parse = |extra: &str| {
        Config::parse(&format!(
            "chains:\n  - chain_id: {tao}\n    enabled: true\n{extra}    execution: {{ datadir: /tmp/tao }}\n"
        ))
    };
    let cfg = parse("").unwrap();
    let section = cfg.chains[0].bittensor.clone().unwrap_or_default();
    assert_eq!(section.sync(), BittensorSync::Full);
    assert_eq!((section.in_peers(), section.out_peers(), section.trie_cache_mb()), (32, 8, 256));
    let warp = parse("    bittensor: { sync: warp, out_peers: 16 }\n").unwrap();
    let section = warp.chains[0].bittensor.clone().unwrap();
    assert_eq!((section.sync(), section.out_peers()), (BittensorSync::Warp, 16));
    assert!(parse("    bittensor: { sync: light }\n").is_err());
    // The EVM's index comes with a full sync, and needs one.
    assert!(cfg.chains[0].bittensor.clone().unwrap_or_default().evm());
    assert!(!section.evm());
    assert!(!parse("    bittensor: { evm: false }\n").unwrap().chains[0].bittensor.clone().unwrap().evm());
    let err = parse("    bittensor: { sync: warp, evm: true }\n").unwrap_err();
    assert!(err.to_string().contains("bittensor.evm needs sync: full"), "{err}");
    let err =
        Config::parse("chains:\n  - chain_id: kaspa:mainnet\n    enabled: true\n    bittensor: {}\n").unwrap_err();
    assert!(err.to_string().contains("only Bittensor chains"), "{err}");
    // Its port clashes with another node's.
    let two = Config::parse(&format!(
        "chains:\n  - chain_id: {tao}\n    enabled: true\n    execution: {{ datadir: /tmp/tao }}\n  - chain_id: 1\n    enabled: true\n    execution: {{ datadir: /tmp/eth, head: {{ source: dev }}, p2p_port: 30332 }}\n"
    ));
    assert!(two.unwrap_err().to_string().contains("p2p_port"));
}

#[test]
fn a_solana_node_and_its_ports() {
    let sol = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    let cfg = Config::parse(&format!(
        "chains:\n  - chain_id: {sol}\n    enabled: true\n    solana: {{ rpc_port: 9000, known_validators: [abc] }}\n    execution: {{ datadir: /tmp/sol }}\n"
    ))
    .unwrap();
    let section = cfg.chains[0].solana.clone().unwrap();
    assert_eq!((section.rpc_port(), section.known_validators.as_deref()), (9000, Some(&["abc".to_owned()][..])));
    // Its RPC's pubsub port is taken too.
    let clash = Config::parse(&format!(
        "chains:\n  - chain_id: {sol}\n    enabled: true\n    execution: {{ datadir: /tmp/sol }}\n  - chain_id: 1\n    enabled: true\n    execution: {{ datadir: /tmp/eth, head: {{ source: dev }}, p2p_port: 8900 }}\n"
    ));
    assert!(clash.unwrap_err().to_string().contains("p2p_port"));
    let two = Config::parse(&format!(
        "chains:\n  - chain_id: {sol}\n    enabled: true\n    execution: {{ datadir: /tmp/a }}\n  - chain_id: \"solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1\"\n    enabled: true\n    solana: {{ rpc_port: 9100 }}\n    execution: {{ datadir: /tmp/b, p2p_port: 9200 }}\n"
    ));
    assert!(two.unwrap_err().to_string().contains("one Solana node"));
    let err = Config::parse("chains:\n  - chain_id: kaspa:mainnet\n    enabled: true\n    solana: {}\n").unwrap_err();
    assert!(err.to_string().contains("only Solana chains"), "{err}");
}

#[test]
fn the_shipped_solana_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/solana.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Solana));
    assert_eq!(cfg.chains[0].solana.as_ref().map(SolanaSection::rpc_port), Some(8899));
}

#[test]
fn the_shipped_bittensor_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/bittensor.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Bittensor));
    assert_eq!(cfg.chains[0].bittensor.as_ref().map(BittensorSection::sync), Some(BittensorSync::Full));
}

#[test]
fn the_shipped_bitcoin_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/bitcoin.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Bitcoin));
    assert_eq!(cfg.chains[0].bitcoin.as_ref().and_then(|b| b.dbcache_mb), Some(4096));
    assert_eq!(cfg.chains[0].bitcoin.as_ref().and_then(|b| b.brc20), Some(true));
}

#[test]
fn the_shipped_avalanche_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/avalanche.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Avalanche));
    let exec = cfg.chains[0].execution.as_ref().unwrap();
    assert_eq!(exec.head.source, HeadSourceKind::Native);
    assert_eq!(cfg.chains[0].avalanche.as_ref().and_then(|a| a.threshold), Some(0.5));
}

#[test]
fn an_avalanche_node_keeps_other_reth_chains_out() {
    let yaml = |second: &str| {
        format!(
            "chains:\n  - chain_id: 43114\n    enabled: true\n    execution:\n      datadir: /tmp/a\n      head:\n        source: native\n{second}"
        )
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.yaml");
    std::fs::write(&path, yaml("")).unwrap();
    Config::load(&path).unwrap();
    std::fs::write(&path, yaml("  - chain_id: 1\n    enabled: true\n    execution:\n      datadir: /tmp/b\n")).unwrap();
    let err = Config::load(&path).unwrap_err().to_string();
    assert!(err.contains("Avalanche"), "{err}");
}

#[test]
fn the_shipped_fraxtal_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/fraxtal.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Fraxtal));
    assert_eq!(cfg.chains[0].execution.as_ref().unwrap().head.source, HeadSourceKind::RpcFollow);
}

#[test]
fn the_shipped_celo_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/celo.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Celo));
    let exec = cfg.chains[0].execution.as_ref().unwrap();
    assert_eq!(exec.head.source, HeadSourceKind::RpcFollow);
    assert!(exec.state_dump.is_some());
}

#[test]
fn the_shipped_mantle_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/mantle.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Mantle));
    let exec = cfg.chains[0].execution.as_ref().unwrap();
    assert_eq!(exec.head.source, HeadSourceKind::RpcFollow);
    assert_eq!(exec.state_block, Some(100_000_000));
    assert!(exec.state_dump.is_some() && exec.legacy.is_some());
}

/// Mantle's node needs its anchor block, and only Mantle names one.
#[test]
fn state_block_is_mantles() {
    let chain = |id: u64, extra: &str| {
        format!("chains:\n  - chain_id: {id}\n    enabled: true\n    execution:\n      datadir: /tmp/m\n{extra}")
    };
    let err = Config::parse(&chain(5000, "")).unwrap_err().to_string();
    assert!(err.contains("state_block is required"), "{err}");
    Config::parse(&chain(5000, "      state_block: 90000000\n")).unwrap();
    let err = Config::parse(&chain(10, "      state_block: 90000000\n")).unwrap_err().to_string();
    assert!(err.contains("only Mantle"), "{err}");
    // Mantle Sepolia too
    let err = Config::parse(&chain(5003, "")).unwrap_err().to_string();
    assert!(err.contains("state_block is required"), "{err}");
    let cfg = Config::parse(&chain(5003, "      state_block: 30000000\n")).unwrap();
    assert_eq!((cfg.chains[0].family, cfg.chains[0].name.as_str()), (Some(Family::Mantle), "Mantle Sepolia"));
}

#[test]
fn the_shipped_base_configs_load() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/base.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::Base));
    assert_eq!(cfg.chains[0].execution.as_ref().unwrap().head.source, HeadSourceKind::RpcFollow);
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/ethereum-base.yaml")).unwrap();
    let base = cfg.chains.iter().find(|c| c.chain_id == ChainId::BASE).unwrap();
    assert_eq!(base.family, Some(Family::Base));
    let exec = base.execution.as_ref().unwrap();
    assert_eq!(exec.head.source, HeadSourceKind::Native);
    assert_eq!(exec.l1.as_ref().and_then(|l1| l1.chain_id), Some(ChainId::ETHEREUM));
}

#[test]
fn the_shipped_celo_configs_load() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/celo.yaml")).unwrap();
    assert_eq!(cfg.chains[0].execution.as_ref().unwrap().head.source, HeadSourceKind::RpcFollow);
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/celo-sepolia.yaml")).unwrap();
    let exec = cfg.chains[0].execution.as_ref().unwrap();
    assert_eq!(exec.head.source, HeadSourceKind::Native);
    assert!(exec.l1.as_ref().is_some_and(|l1| l1.beacon.is_some() && l1.rpc.is_some()));
}

#[test]
fn the_shipped_hyperevm_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/hyperevm.yaml")).unwrap();
    assert_eq!(cfg.chains[0].family, Some(Family::HyperEvm));
    let archive = cfg.chains[0].execution.as_ref().unwrap().archive.as_ref().unwrap();
    assert!(archive.s3 && archive.local.is_some());
}

#[test]
fn only_hyperevm_reads_an_archive_and_it_needs_a_source() {
    let chain = |id: u64, archive: &str| {
        format!("chains:\n  - chain_id: {id}\n    enabled: true\n    execution:\n      datadir: /tmp/x\n{archive}")
    };
    assert!(Config::parse(&chain(999, "")).is_err(), "HyperEVM needs an archive");
    assert!(Config::parse(&chain(999, "      archive: {}\n")).is_err(), "an archive needs a source");
    assert!(Config::parse(&chain(999, "      archive: { s3: true }\n")).is_ok());
    assert!(Config::parse(&chain(1, "      archive: { s3: true }\n")).is_err(), "only HyperEVM");
}

#[test]
fn flashblocks_are_for_op_stack_chains_and_take_a_websocket() {
    let chain = |id: u64, flashblocks: &str| {
        format!("chains:\n  - chain_id: {id}\n    enabled: true\n    execution:\n      datadir: /tmp/x\n{flashblocks}")
    };
    let ok =
        Config::parse(&chain(8453, "      flashblocks: { url: \"wss://mainnet.flashblocks.base.org/ws\" }\n")).unwrap();
    let fb = ok.chains[0].execution.as_ref().unwrap().flashblocks.as_ref().unwrap();
    assert!(!fb.consensus);
    assert!(
        Config::parse(&chain(130, "      flashblocks: { url: \"wss://x\", consensus: true }\n")).is_ok(),
        "Unichain (OP Stack)"
    );
    assert!(Config::parse(&chain(1, "      flashblocks: { url: \"wss://x\" }\n")).is_err(), "not Ethereum");
    assert!(Config::parse(&chain(8453, "      flashblocks: { url: \"https://x\" }\n")).is_err(), "a websocket");
}

#[test]
fn a_pruned_evm_node_keeps_a_window_of_history_and_traces_nothing() {
    let chain = |id: u64, exec: &str, extra: &str| {
        format!("chains:\n  - chain_id: {id}\n    enabled: true\n{extra}    execution:\n      datadir: /tmp/x\n{exec}")
    };
    // archive: full history, no window
    let archive = Config::parse(&chain(1, "", "")).unwrap();
    assert_eq!(archive.chains[0].history_window(), None);
    assert!(Config::parse(&chain(1, "", "    activity_window: 7d\n")).is_err(), "an archive node keeps everything");
    // full and minimal: 30 days unless set
    let full = Config::parse(&chain(1, "      mode: full\n", "")).unwrap();
    assert_eq!(full.chains[0].history_window(), Some(Duration::from_secs(30 * 86_400)));
    let minimal = Config::parse(&chain(1, "      mode: minimal\n", "    activity_window: 7d\n")).unwrap();
    assert_eq!(minimal.chains[0].history_window(), Some(Duration::from_secs(7 * 86_400)));
    assert!(minimal.chains[0].execution.as_ref().unwrap().mode.is_pruned());
    // nothing to trace or replay from on a pruned node
    assert!(Config::parse(&chain(1, "      mode: full\n", "    trace_native: true\n")).is_err());
    assert!(Config::parse(&chain(1, "      mode: minimal\n", "    start_block: 20000000\n")).is_err());
}

#[test]
fn snapshots_are_for_ethereum_nodes() {
    let chain = |id: u64, exec: &str| {
        format!("chains:\n  - chain_id: {id}\n    enabled: true\n    execution:\n      datadir: /tmp/x\n{exec}")
    };
    let lite = Config::parse(&chain(1, "      mode: minimal\n      snapshot: {}\n")).unwrap();
    let snapshot = lite.chains[0].execution.as_ref().unwrap().snapshot.as_ref().unwrap();
    assert!(snapshot.verify_state && snapshot.manifest.is_none());
    let custom =
        Config::parse(&chain(1, "      snapshot: { manifest: /data/manifest.json, verify_state: false }\n")).unwrap();
    assert!(!custom.chains[0].execution.as_ref().unwrap().snapshot.as_ref().unwrap().verify_state);
    assert!(Config::parse(&chain(8453, "      snapshot: {}\n")).is_err(), "not Base's nodes");
    assert!(Config::parse(&chain(1, "      snapshot: {}\n      era: { enabled: true }\n")).is_err());
    // an archive snapshot keeps every state, so tracing re-executes as from genesis; a pruned
    // one keeps none, which the pruned-node rule refuses
    let traced = |mode: &str| {
        format!(
            "chains:\n  - chain_id: 1\n    enabled: true\n    trace_native: true\n    execution:\n      datadir: /tmp/x\n{mode}      snapshot: {{}}\n"
        )
    };
    assert!(Config::parse(&traced("")).is_ok());
    assert!(Config::parse(&traced("      mode: minimal\n")).is_err());
}

#[test]
fn the_shipped_lite_mainnet_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/mainnet-lite.yaml")).unwrap();
    let chain = &cfg.chains[0];
    let exec = chain.execution.as_ref().unwrap();
    assert_eq!(exec.mode, ExecutionMode::Minimal);
    assert!(exec.snapshot.as_ref().is_some_and(|s| s.verify_state && s.manifest.is_none()));
    assert_eq!(chain.history_window(), Some(Duration::from_secs(30 * 86_400)));
    assert!(!chain.trace_native);
}

#[test]
fn the_shipped_private_dev_config_loads() {
    let cfg = Config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/../../configs/dev-private.yaml")).unwrap();
    assert!(cfg.private.enabled);
    assert_eq!(cfg.private.issuance.epoch, Duration::from_secs(2));
    assert_eq!(cfg.private.max_bucket_bins_log2, 13);
    let private = cfg.chains[0].private.as_ref().unwrap();
    assert!(private.accounts && private.holdings);
}

#[test]
fn private_tables_need_the_endpoint_and_a_node() {
    let base = "chains:\n  - chain_id: 1337\n    enabled: true\n    private: {}\n";
    let err = Config::parse(base).unwrap_err().to_string();
    assert!(err.contains("top-level private section"), "{err}");
    let err = Config::parse(&format!("{base}private:\n  enabled: true\n")).unwrap_err().to_string();
    assert!(err.contains("needs an execution section"), "{err}");
    let holdings_only = "chains:\n  - chain_id: 1337\n    enabled: true\n    private:\n      accounts: false\nprivate:\n  enabled: true\n";
    assert!(Config::parse(holdings_only).is_ok());
}
