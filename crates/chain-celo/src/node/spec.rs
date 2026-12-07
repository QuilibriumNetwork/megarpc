//! Celo's chain specs for the node (celo-reth's `chainspec/`, celo-kona `main`, MIT): the genesis
//! Celo's nodes start from (embedded zstd-compressed with a dictionary, as celo-reth embeds it),
//! the fork schedule of Celo's superchain-registry TOML merged over the genesis's (whose snapshot
//! predates the later forks), and Celo's own forks in the fork id op-geth's peers check:
//! Gingerbread (Celo L1's last EVM upgrade, by block) and Cel2 (the L2 cutover, by time). No
//! execution rule branches on them.
//!
//! Mainnet's genesis is Celo L1's block 0, hashed as Celo hashed headers before Gingerbread. Its
//! state isn't the node's start: an L2 node starts from the cutover's state ([`super::cel2`]), so
//! the spec carries no genesis allocation (celo-reth writes only the genesis header too: the
//! allocation's Registry slot would collide with the dump's).

use std::io::Read;
use std::sync::Arc;

use alloy_genesis::Genesis;
use alloy_hardforks::{ForkCondition, Hardfork};
use eyre::{WrapErr, eyre};
use reth_network_peers::TrustedPeer;
use reth_optimism_chainspec::OpChainSpec;
use reth_primitives_traits::SealedHeader;

use crate::chainspec::{CELO_MAINNET, CELO_SEPOLIA};

const DICTIONARY: &[u8] = include_bytes!("../../res/genesis/dictionary");
const MAINNET_GENESIS: &[u8] = include_bytes!("../../res/genesis/mainnet.json.zst");
const SEPOLIA_GENESIS: &[u8] = include_bytes!("../../res/genesis/sepolia.json.zst");
const MAINNET_TOML: &str = include_str!("../../res/genesis/mainnet.toml");
const SEPOLIA_TOML: &str = include_str!("../../res/genesis/sepolia.toml");

/// cLabs' execution-layer nodes (celo-org/celo-l2-node-docker-compose, `envs/<network>/op-reth.env`,
/// MIT).
const MAINNET_BOOTNODES: &[&str] = &[
    "enode://28f4fcb7f38c1b012087f7aef25dcb0a1257ccf1cdc4caa88584dc25416129069b514908c8cead5d0105cb0041dd65cd4ee185ae0d379a586fb07b1447e9de38@34.169.212.31:30303",
    "enode://d8bd74ff69922c3c2871ddbe24021c582e80707140f63818ad2ae0663bf9f9fdca23fc3179036e1219d5ff8182ab634d06d79cee346cd5a3ace3f366d6b2292f@34.82.139.199:30303",
    "enode://a9077c3e030206954c5c7f22cc16a32cb5013112aa8985e3575fadda7884a508384e1e63c077b7d9fcb4a15c716465d8585567f047c564ada2e823145591e444@34.82.84.247:30303",
    "enode://029b007a7a56acbaa8ea50ec62cda279484bf3843fae1646f690566f784aca50e7d732a9a0530f0541e5ed82ba9bf2a4e21b9021559c5b8b527b91c9c7a38579@34.168.45.168:30303",
    "enode://ab999db751265c714b171344de1972ed74348162de465a0444f56e50b8cfd048725b213ba1fe48c15e3dfb0638e685ea9a21b8447a54eb2962c6768f43018e5c@34.79.3.199:30303",
    "enode://9d86d92fb38a429330546fe1aefce264e1f55c5d40249b63153e7df744005fa3c1e2da295e307041fd30ab1c618715f362c932c28715bc20bed7ae4fc76dea81@34.77.144.164:30303",
    "enode://c82c31f21dd5bbb8dc35686ff67a4353382b4017c9ec7660a383ccb5b8e3b04c6d7aefe71203e550382f6f892795728570f8190afd885efcb7b78fa398608699@34.76.202.74:30303",
    "enode://4151336075dd08eb6c75bfd63855e8a4bd6fd0f91ae4a81b14930f2671e16aee55495c139380c16e1094a49691875e69e40a3a5e2b4960c7859e7eb5745f9387@35.205.149.224:30303",
];

/// cLabs' Celo Sepolia execution-layer nodes (the same source).
const SEPOLIA_BOOTNODES: &[&str] = &[
    "enode://7fd35dfea27042fe008c74ea97c7a41254b293152730419a6e9bcd84bb03c7ced418c1043e2ef6ad63d2facca6fbdacfbf7c4bfcf33ee7e9a0e6b7eb0617595d@34.169.104.197:30303",
    "enode://151bcf170585971fc78129d9c16af355a1a53e1c825ce1ac20700ea754aa33eda60ca83de6f954bfed8d36c53f33295d93dbc3da9d549d6547d09467806b4b3d@104.199.124.11:30303",
    "enode://aa5fb766438ac5a0354eb2eec1c0c002b56bb2ce7ed44f0e76e019cbb931222faa9ecfb0fa0055c0c62a2fcf04492d4129349a1045dfef140585250281885e4b@34.83.115.97:30303",
];

/// Celo's forks outside OP's set; they only shift the fork id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CeloHardfork {
    /// Celo L1's last EVM upgrade (mainnet block 21,616,000).
    Gingerbread,
    /// The L2 cutover (mainnet 1,742,957,258).
    Cel2,
}

impl Hardfork for CeloHardfork {
    fn name(&self) -> &'static str {
        match self {
            Self::Gingerbread => "Gingerbread",
            Self::Cel2 => "Cel2",
        }
    }
}

/// The node's spec for a Celo chain (mainnet or Sepolia).
pub fn chain_spec(chain_id: u64) -> eyre::Result<Arc<OpChainSpec>> {
    let (compressed, toml) = match chain_id {
        CELO_MAINNET => (MAINNET_GENESIS, MAINNET_TOML),
        CELO_SEPOLIA => (SEPOLIA_GENESIS, SEPOLIA_TOML),
        _ => return Err(eyre!("no embedded genesis for Celo chain {chain_id}")),
    };
    let mut genesis = decompress(compressed).wrap_err("decoding Celo's embedded genesis")?;
    merge_toml_forks(&mut genesis, toml)?;
    let gingerbread = extra_u64(&genesis, "gingerbreadBlock");
    let cel2 = extra_u64(&genesis, "cel2Time");
    let mut spec: OpChainSpec = genesis.into();
    if let Some(block) = gingerbread {
        spec.inner.hardforks.insert(CeloHardfork::Gingerbread, ForkCondition::Block(block));
    }
    if let Some(time) = cel2 {
        spec.inner.hardforks.insert(CeloHardfork::Cel2, ForkCondition::Timestamp(time));
    }
    if gingerbread.is_some_and(|block| block > 0) {
        // (Celo L1 hashed headers without the fields Gingerbread added)
        let header = spec.inner.genesis_header.header().clone();
        let hash = celo_alloy_consensus::pre_gingerbread_header_hash(&header);
        spec.inner.genesis_header = SealedHeader::new(header, hash);
    }
    if chain_id == CELO_MAINNET {
        spec.inner.genesis.alloc.clear();
    }
    Ok(Arc::new(spec))
}

/// cLabs' execution-layer bootnodes for a Celo chain.
pub fn bootnodes(chain_id: u64) -> eyre::Result<Vec<TrustedPeer>> {
    let enodes: &[&str] = match chain_id {
        CELO_MAINNET => MAINNET_BOOTNODES,
        CELO_SEPOLIA => SEPOLIA_BOOTNODES,
        _ => &[],
    };
    enodes.iter().map(|enode| enode.parse().map_err(|e| eyre!("bootnode {enode}: {e}"))).collect()
}

/// Celo Chaos, a Celo testnet (celo-kona pins its Espresso settings too).
pub const CELO_CHAOS: u64 = 11_162_320;

/// Espresso's batch authentication for a Celo chain: celo-kona's program-pinned settings
/// (`boot.rs`; mainnet and Sepolia haven't scheduled it, Chaos has). The settings are consensus
/// rules, pinned per chain rather than read from a rollup.json.
pub fn batch_auth(chain_id: u64) -> eyre::Result<Option<kona_derive::BatchAuthConfig>> {
    match chain_id {
        CELO_MAINNET | CELO_SEPOLIA => Ok(None),
        CELO_CHAOS => Ok(Some(kona_derive::BatchAuthConfig {
            authenticator_address: alloy_primitives::address!("b4B5343d9635b05cA4FbdB09BB4929E21A1A8B37"),
            espresso_time: 1_782_910_800,
        })),
        _ => Err(eyre!("no Espresso settings for Celo chain {chain_id}")),
    }
}

/// Celo's rollup config for kona: the superchain registry's (kona's registry), with the fork times
/// and the genesis of Celo's chain TOML, which the registry's snapshot predates (Jovian) and, for
/// Celo Sepolia, gets wrong (its L2 genesis hash isn't block 0's). Its alt-DA parameters aren't
/// kona's concern: megarpc's EigenDA layer resolves the commitments (`crates/eigenda`).
pub fn rollup_config(chain_id: u64) -> eyre::Result<kona_genesis::RollupConfig> {
    let mut rollup =
        megarpc_chain_op::rollup_config(chain_id).ok_or_else(|| eyre!("no rollup config for Celo chain {chain_id}"))?;
    let toml = match chain_id {
        CELO_MAINNET => MAINNET_TOML,
        CELO_SEPOLIA => SEPOLIA_TOML,
        _ => return Err(eyre!("no chain TOML for Celo chain {chain_id}")),
    };
    let parsed: toml::Value = toml::from_str(toml).wrap_err("Celo's chain TOML")?;
    if let Some(forks) = parsed.get("hardforks").and_then(toml::Value::as_table) {
        let at = |key: &str| forks.get(key).and_then(toml::Value::as_integer).and_then(|t| u64::try_from(t).ok());
        let h = &mut rollup.hardforks;
        for (key, field) in [
            ("canyon_time", &mut h.canyon_time),
            ("delta_time", &mut h.delta_time),
            ("ecotone_time", &mut h.ecotone_time),
            ("fjord_time", &mut h.fjord_time),
            ("granite_time", &mut h.granite_time),
            ("holocene_time", &mut h.holocene_time),
            ("pectra_blob_schedule_time", &mut h.pectra_blob_schedule_time),
            ("isthmus_time", &mut h.isthmus_time),
            ("jovian_time", &mut h.jovian_time),
            ("karst_time", &mut h.karst_time),
        ] {
            if let Some(time) = at(key) {
                *field = Some(time);
            }
        }
    }
    if let Some(genesis) = parsed.get("genesis") {
        let text = |v: Option<&toml::Value>| v.and_then(toml::Value::as_str).map(str::to_owned);
        let number = |v: Option<&toml::Value>| v.and_then(toml::Value::as_integer).and_then(|n| u64::try_from(n).ok());
        let block = |name: &str| -> eyre::Result<Option<alloy_eips::BlockNumHash>> {
            let Some(b) = genesis.get(name) else { return Ok(None) };
            let (Some(hash), Some(number)) = (text(b.get("hash")), number(b.get("number"))) else { return Ok(None) };
            Ok(Some(alloy_eips::BlockNumHash { number, hash: hash.parse().wrap_err("a genesis hash")? }))
        };
        if let Some(l1) = block("l1")? {
            rollup.genesis.l1 = l1;
        }
        if let Some(l2) = block("l2")? {
            rollup.genesis.l2 = l2;
        }
        if let Some(time) = number(genesis.get("l2_time")) {
            rollup.genesis.l2_time = time;
        }
    }
    Ok(rollup)
}

fn decompress(compressed: &[u8]) -> eyre::Result<Genesis> {
    let mut decoder = zstd::stream::read::Decoder::with_dictionary(compressed, DICTIONARY)?;
    let mut json = Vec::with_capacity(compressed.len() * 8);
    decoder.read_to_end(&mut json)?;
    Ok(serde_json::from_slice(&json)?)
}

/// The TOML's `[hardforks]` table over the genesis config's (celo-reth's `merge_toml_hardforks`).
fn merge_toml_forks(genesis: &mut Genesis, toml: &str) -> eyre::Result<()> {
    let parsed: toml::Value = toml::from_str(toml).wrap_err("Celo's chain TOML")?;
    let Some(forks) = parsed.get("hardforks").and_then(toml::Value::as_table) else { return Ok(()) };
    for (key, value) in forks {
        let Some(at) = value.as_integer().filter(|n| *n >= 0) else { continue };
        genesis.config.extra_fields.insert(snake_to_camel(key), serde_json::Value::from(at as u64));
    }
    Ok(())
}

fn snake_to_camel(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = false;
    for c in name.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn extra_u64(genesis: &Genesis, key: &str) -> Option<u64> {
    genesis.config.extra_fields.get(key).and_then(serde_json::Value::as_u64)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::b256;
    use reth_chainspec::EthChainSpec;
    use reth_optimism_forks::{OpHardfork, OpHardforks};

    use super::*;

    fn fork(spec: &OpChainSpec, fork: impl Hardfork) -> ForkCondition {
        spec.inner.hardforks.fork(fork)
    }

    #[test]
    fn mainnets_rollup_config() {
        let rollup = rollup_config(CELO_MAINNET).unwrap();
        assert_eq!(rollup.l2_chain_id.id(), CELO_MAINNET);
        assert_eq!(rollup.genesis.l2.number, 31_056_500);
        assert_eq!(rollup.hardforks.jovian_time, Some(1_774_958_788));
        assert_eq!(rollup.batch_inbox_address, alloy_primitives::address!("0xff00000000000000000000000000000000042220"));
        assert_eq!(
            rollup.genesis.system_config.unwrap().batcher_address,
            alloy_primitives::address!("0x0cd08c7f7a96aa9635f761b49216b9ea74c5ca60")
        );
    }

    /// Celo Sepolia's genesis is its TOML's, not the registry's.
    #[test]
    fn sepolias_rollup_config() {
        let rollup = rollup_config(CELO_SEPOLIA).unwrap();
        assert_eq!(rollup.genesis.l2.hash, b256!("0xabcc77fb92a7ea1e7d330042d81200585d251355b33408ed1c27fb54175b1fe2"));
        assert_eq!(rollup.genesis.l2.number, 0);
        assert_eq!(rollup.genesis.l1.number, 8_825_790);
        assert_eq!(rollup.genesis.l2_time, 1_753_283_988);
        assert_eq!((rollup.block_time, rollup.seq_window_size, rollup.max_sequencer_drift), (1, 7_200, 600));
        assert_eq!(rollup.batch_inbox_address, alloy_primitives::address!("0x00076c1f80CdB1D670046465c5ccD04E9E78c1F0"));
        assert_eq!(rollup.l1_system_config_address, alloy_primitives::address!("0x760a5F022C9940f4A074e0030be682F560d29818"));
        assert_eq!(
            rollup.genesis.system_config.unwrap().batcher_address,
            alloy_primitives::address!("0xE80D3F16E4D44A5127E1BD6ad9ed4E17A96475F0")
        );
        assert_eq!(rollup.hardforks.granite_time, Some(0));
        assert_eq!(batch_auth(CELO_SEPOLIA).unwrap(), None);
    }

    #[test]
    fn mainnet() {
        let spec = chain_spec(CELO_MAINNET).unwrap();
        assert_eq!(spec.chain().id(), CELO_MAINNET);
        // (op-geth's)
        assert_eq!(spec.genesis_hash(), b256!("0x19ea3339d3c8cda97235bc8293240d5b9dadcdfbb5d4b0b90ee731cac1bd11c3"));
        assert_eq!(fork(&spec, CeloHardfork::Gingerbread), ForkCondition::Block(21_616_000));
        assert_eq!(fork(&spec, CeloHardfork::Cel2), ForkCondition::Timestamp(1_742_957_258));
        assert_eq!(spec.op_fork_activation(OpHardfork::Bedrock).block_number(), Some(super::super::cel2::CEL2_BLOCK));
        assert_eq!(fork(&spec, OpHardfork::Holocene), ForkCondition::Timestamp(1_752_073_200));
        assert_eq!(fork(&spec, OpHardfork::Isthmus), ForkCondition::Timestamp(1_752_073_200));
        assert_eq!(fork(&spec, OpHardfork::Jovian), ForkCondition::Timestamp(1_774_958_788));
        assert!(spec.inner.genesis.alloc.is_empty());
        assert_eq!(bootnodes(CELO_MAINNET).unwrap().len(), MAINNET_BOOTNODES.len());
    }

    #[test]
    fn sepolia() {
        let spec = chain_spec(CELO_SEPOLIA).unwrap();
        assert_eq!(spec.chain().id(), CELO_SEPOLIA);
        assert_eq!(spec.genesis_hash(), b256!("0xabcc77fb92a7ea1e7d330042d81200585d251355b33408ed1c27fb54175b1fe2"));
        assert!(matches!(fork(&spec, CeloHardfork::Cel2), ForkCondition::Timestamp(_)));
        assert_eq!(bootnodes(CELO_SEPOLIA).unwrap().len(), SEPOLIA_BOOTNODES.len());
        assert_eq!(spec.op_fork_activation(OpHardfork::Bedrock).block_number(), Some(0));
    }

    /// The schedule the node's spec gives matches the executor's ([`crate::chainspec::CeloChain`]).
    #[test]
    fn schedules_agree() {
        for chain in [crate::chainspec::CeloChain::mainnet(), crate::chainspec::CeloChain::sepolia()] {
            let spec = chain_spec(chain.chain_id).unwrap();
            let forks = chain.op_forks();
            for time in chain.op.iter().flatten().filter(|t| **t > 0) {
                for t in [time - 1, *time, time + 1] {
                    assert_eq!(
                        reth_optimism_evm::revm_spec_by_timestamp_after_bedrock(&*spec, t),
                        alloy_op_evm::spec_by_timestamp_after_bedrock(&forks, t),
                        "{} at {t}",
                        chain.name
                    );
                }
            }
        }
    }
}
